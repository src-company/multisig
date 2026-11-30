// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import "../src/Multisig.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";
import {IPQVerifier, STATELESS} from "../src/mods/interfaces/IPQVerifier.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";

/// @dev A stand-in stateless scheme: valid iff the signature is
/// keccak256(publicKey, digest). Lets the executor's stateless path and
/// mixed-scheme wallets be tested independently of any real scheme.
contract MockStatelessVerifier is IPQVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        pure
        returns (bool, uint256)
    {
        bool ok = signature.length == 32 && bytes32(signature) == keccak256(abi.encode(publicKey, digest));
        return ok ? (true, STATELESS) : (false, 0);
    }
}

/// @dev Accepts anything as one-time index 5: isolates the executor's burn.
contract MockFixedIndexVerifier is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool, uint256) {
        return (true, 5);
    }
}

contract PQSink {
    fallback() external payable {}
}

contract PQExecutorTest is Test {
    using HashSigSigner for HashSigSigner.Signer;

    MultisigFactory factory;
    PQExecutor pq;
    WotsXmssVerifier wots;
    MockStatelessVerifier stateless;
    PQSink sink;

    uint256 pk1 = 0xA1;
    uint256 pk2 = 0xB2;
    address owner1;
    address owner2;

    uint8 constant HEIGHT = 3;

    // Three WOTS signers, ordered by key id so index i matches the configured list.
    HashSigSigner.Signer[3] signers;
    PQExecutor.KeyInput[3] inputs;

    uint256 nextSalt;

    function setUp() public {
        owner1 = vm.addr(pk1);
        owner2 = vm.addr(pk2);
        factory = new MultisigFactory();
        pq = new PQExecutor();
        wots = new WotsXmssVerifier();
        stateless = new MockStatelessVerifier();
        sink = new PQSink();

        HashSigSigner.Signer[3] memory ss;
        PQExecutor.KeyInput[3] memory ks;
        bytes32[3] memory ids;
        for (uint256 i; i < 3; ++i) {
            ss[i] = HashSigSigner.Signer(
                keccak256(abi.encode("pq secret", i)), keccak256(abi.encode("pq seed", i)), HEIGHT
            );
            HashSigExecutor.Key memory k = ss[i].publicKey();
            ks[i] = PQExecutor.KeyInput(address(wots), abi.encode(k.seed, k.root, k.height));
            ids[i] = keccak256(abi.encode(ks[i].verifier, ks[i].publicKey));
        }
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (ids[i] > ids[j]) {
                    (ids[i], ids[j]) = (ids[j], ids[i]);
                    (ss[i], ss[j]) = (ss[j], ss[i]);
                    (ks[i], ks[j]) = (ks[j], ks[i]);
                }
            }
        }
        for (uint256 i; i < 3; ++i) {
            signers[i] = ss[i];
            inputs[i] = ks[i];
        }
    }

    // ───────── Helpers ─────────

    function _inputs() internal view returns (PQExecutor.KeyInput[] memory list) {
        list = new PQExecutor.KeyInput[](3);
        for (uint256 i; i < 3; ++i) {
            list[i] = inputs[i];
        }
    }

    function _owners() internal view returns (address[] memory o) {
        o = new address[](2);
        (o[0], o[1]) = owner1 < owner2 ? (owner1, owner2) : (owner2, owner1);
    }

    function _deployWith(PQExecutor.KeyInput[] memory keys, uint16 threshold, uint32 walletDelay, uint32 pqDelay)
        internal
        returns (Multisig w)
    {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (keys, threshold, pqDelay, new address[](0), uint16(0)));
        w = Multisig(
            payable(factory.createWithCalls(_owners(), walletDelay, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 10 ether);
    }

    function _deploy() internal returns (Multisig) {
        return _deployWith(_inputs(), 2, 0, 0);
    }

    /// @dev A WOTS signature from signer `i` (= key index i) at `leaf`.
    function _wotsSig(uint256 i, uint256 leaf, bytes32 digest) internal view returns (PQExecutor.Sig memory) {
        HashSigExecutor.Sig memory s = HashSigSigner.sign(signers[i], i, leaf, digest);
        return PQExecutor.Sig(i, abi.encode(s.leaf, s.r, s.chain, s.path));
    }

    function _two(bytes32 digest, uint256 a, uint256 la, uint256 b, uint256 lb)
        internal
        view
        returns (PQExecutor.Sig[] memory s)
    {
        s = new PQExecutor.Sig[](2);
        s[0] = _wotsSig(a, la, digest);
        s[1] = _wotsSig(b, lb, digest);
    }

    function _digest(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes32) {
        (,, uint32 n,) = pq.configs(address(w));
        return pq.getExecuteHash(address(w), to, value, data, n);
    }

    function _ecdsa(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes memory) {
        bytes32 hash = w.getTransactionHash(to, value, data, w.nonce());
        (uint256 a, uint256 b) = owner1 < owner2 ? (pk1, pk2) : (pk2, pk1);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(a, hash);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(b, hash);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    // ───────── WotsXmssVerifier ─────────

    function test_wots_verifiesAndReturnsLeaf() public view {
        bytes32 d = keccak256("d");
        PQExecutor.Sig memory s = _wotsSig(0, 5, d);
        (bool ok, uint256 leaf) = wots.verify(inputs[0].publicKey, d, s.signature);
        assertTrue(ok);
        assertEq(leaf, 5);
    }

    function test_wots_rejectsWrongDigestOrKey() public view {
        bytes32 d = keccak256("d");
        bytes memory sig = _wotsSig(0, 1, d).signature;
        (bool ok, uint256 idx) = wots.verify(inputs[0].publicKey, keccak256("other"), sig);
        assertFalse(ok);
        assertEq(idx, 0);
        (ok,) = wots.verify(inputs[1].publicKey, d, sig);
        assertFalse(ok);
    }

    function test_wots_rejectsTampering() public view {
        bytes32 d = keccak256("d");
        bytes memory sig = _wotsSig(0, 2, d).signature;
        bytes memory pk = inputs[0].publicKey;
        // leaf word, r, a chain value, a path sibling
        uint256[4] memory at = [uint256(31), 63, 64 + 32 * 40 + 7, 70 * 32 + 32 + 32 + 3];
        for (uint256 k; k < 4; ++k) {
            bytes memory t = bytes.concat(sig);
            t[at[k]] = bytes1(uint8(t[at[k]]) ^ 1);
            (bool ok,) = wots.verify(pk, d, t);
            assertFalse(ok);
        }
    }

    function test_wots_rejectsMalformedWithoutReverting() public view {
        bytes32 d = keccak256("d");
        bytes memory sig = _wotsSig(0, 2, d).signature;
        bytes memory pk = inputs[0].publicKey;
        bool ok;
        (ok,) = wots.verify(pk, d, bytes.concat(sig, hex"00"));
        assertFalse(ok);
        (ok,) = wots.verify(pk, d, _cut(sig, 32));
        assertFalse(ok);
        (ok,) = wots.verify(_cut(pk, 1), d, sig);
        assertFalse(ok);
        (ok,) = wots.verify(pk, d, "");
        assertFalse(ok);
        // wrong path offset
        bytes memory t = bytes.concat(sig);
        t[69 * 32 + 31] = bytes1(uint8(t[69 * 32 + 31]) ^ 0x20);
        (ok,) = wots.verify(pk, d, t);
        assertFalse(ok);
        // height above 32
        bytes memory tall = bytes.concat(pk);
        tall[95] = bytes1(uint8(33));
        (ok,) = wots.verify(tall, d, sig);
        assertFalse(ok);
        // leaf out of range for the height
        t = bytes.concat(sig);
        t[31] = bytes1(uint8(1 << HEIGHT));
        (ok,) = wots.verify(pk, d, t);
        assertFalse(ok);
    }

    function _cut(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(b.length - n);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[i];
        }
    }

    /// @dev Arbitrary bytes never revert the verifier.
    function testFuzz_wots_neverReverts(bytes calldata pk, bytes32 d, bytes calldata sig) public view {
        (bool ok, uint256 idx) = wots.verify(pk, d, sig);
        if (!ok) assertEq(idx, 0);
    }

    /// @dev Flipping any single bit anywhere in a valid signature or public
    /// key makes it invalid.
    function testFuzz_wots_anyBitFlipFails(uint256 pos, uint8 bit, bool inKey) public view {
        bytes32 d = keccak256("flip");
        bytes memory sig = _wotsSig(2, 3, d).signature;
        bytes memory pk = bytes.concat(inputs[2].publicKey);
        bytes memory target = inKey ? pk : sig;
        pos %= target.length;
        target[pos] = bytes1(uint8(target[pos]) ^ uint8(1 << (bit % 8)));
        (bool ok, uint256 idx) = wots.verify(pk, d, sig);
        assertFalse(ok);
        assertEq(idx, 0);
    }

    /// @dev Correctly sized but random signatures, at any height, never revert
    /// and never verify.
    function testFuzz_wots_randomShapedNeverReverts(bytes32 seed, bytes32 root, uint8 height, bytes32 fill)
        public
        view
    {
        height %= 40;
        bytes memory pk = abi.encode(seed, root, height);
        uint256 h = height > 32 ? 32 : height;
        bytes memory sig = new bytes(70 * 32 + 32 + 32 * h);
        for (uint256 i; i < sig.length; i += 32) {
            bytes32 word = keccak256(abi.encode(fill, i));
            assembly ("memory-safe") {
                mstore(add(add(sig, 0x20), i), word)
            }
        }
        (bool ok,) = wots.verify(pk, keccak256("x"), sig);
        assertFalse(ok);
    }

    function testFuzz_wots_validAnyDigestAnyLeaf(bytes32 d, uint8 leaf) public view {
        leaf %= uint8(1 << HEIGHT);
        (bool ok, uint256 idx) = wots.verify(inputs[1].publicKey, d, _wotsSig(1, leaf, d).signature);
        assertTrue(ok);
        assertEq(idx, leaf);
    }

    // ───────── Executor: authorisation and one-time burn ─────────

    function test_execute_wots() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _two(d, 0, 0, 1, 0), "");
        assertEq(address(sink).balance, 1);
        PQExecutor.Key[] memory ks = pq.getKeys(address(w));
        assertTrue(pq.isUsed(ks[0].id, 0));
        assertTrue(pq.isUsed(ks[1].id, 0));
        assertFalse(pq.isUsed(ks[2].id, 0));
        assertEq(ks[0].id, pq.keyId(address(wots), inputs[0].publicKey));
    }

    function test_execute_revertReplay() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        pq.execute(address(w), address(sink), 1, "", s, "");
        vm.expectRevert(PQExecutor.InvalidSig.selector); // nonce moved
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertOneTimeReused() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _two(d, 0, 0, 1, 0), "");
        d = _digest(w, address(sink), 2, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 1, 1, 0); // key 1 reuses leaf 0
        vm.expectRevert(PQExecutor.OneTimeUsed.selector);
        pq.execute(address(w), address(sink), 2, "", s, "");
    }

    function test_execute_revertBadSigs() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 2, "", s, ""); // wrong message
        s = _two(d, 0, 0, 0, 1);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, ""); // same key twice
        s = _two(d, 1, 0, 0, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, ""); // descending
        PQExecutor.Sig[] memory one = new PQExecutor.Sig[](1);
        one[0] = _wotsSig(0, 0, d);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", one, ""); // too few
    }

    function test_execute_failureBurnsNothing() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        s[1].signature[100] = bytes1(uint8(s[1].signature[100]) ^ 1);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertFalse(pq.isUsed(pq.getKeys(address(w))[0].id, 0));
    }

    /// @dev The burn is the executor's: a verifier that always names index 5
    /// still cannot get index 5 past the bitmap twice.
    function test_execute_burnIsPerKeyAndEnforced() public {
        MockFixedIndexVerifier fixedV = new MockFixedIndexVerifier();
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(fixedV), hex"01");
        Multisig w = _deployWith(k, 1, 0, 0);
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
        s[0] = PQExecutor.Sig(0, hex"");
        pq.execute(address(w), address(sink), 1, "", s, "");
        vm.expectRevert(PQExecutor.OneTimeUsed.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    // ───────── Stateless and mixed schemes ─────────

    function _statelessSig(uint256 keyIndex, bytes memory pk, bytes32 d) internal pure returns (PQExecutor.Sig memory) {
        return PQExecutor.Sig(keyIndex, abi.encode(keccak256(abi.encode(pk, d))));
    }

    function test_stateless_executesAndBurnsNothing() public {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(stateless), hex"aa");
        Multisig w = _deployWith(k, 1, 0, 0);
        for (uint256 i; i < 3; ++i) {
            bytes32 d = _digest(w, address(sink), 1, "");
            PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
            s[0] = _statelessSig(0, hex"aa", d);
            pq.execute(address(w), address(sink), 1, "", s, "");
        }
        assertEq(address(sink).balance, 3);
    }

    /// @dev One wallet, two schemes: a WOTS key and a stateless key co-sign.
    function test_mixed_wotsAndStateless() public {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](2);
        PQExecutor.KeyInput memory a = inputs[0];
        PQExecutor.KeyInput memory b = PQExecutor.KeyInput(address(stateless), hex"bb");
        bool aFirst = keccak256(abi.encode(a.verifier, a.publicKey)) < keccak256(abi.encode(b.verifier, b.publicKey));
        (k[0], k[1]) = aFirst ? (a, b) : (b, a);
        Multisig w = _deployWith(k, 2, 0, 0);

        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](2);
        HashSigExecutor.Sig memory ws = HashSigSigner.sign(signers[0], 0, 0, d);
        PQExecutor.Sig memory wsig = PQExecutor.Sig(aFirst ? 0 : 1, abi.encode(ws.leaf, ws.r, ws.chain, ws.path));
        PQExecutor.Sig memory ssig = _statelessSig(aFirst ? 1 : 0, hex"bb", d);
        (s[0], s[1]) = aFirst ? (wsig, ssig) : (ssig, wsig);
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertEq(address(sink).balance, 1);
    }

    // ───────── Configure ─────────

    function test_configure_validation() public {
        PQExecutor.KeyInput[] memory k = _inputs();
        address[] memory none = new address[](0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 0, 0, none, 0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 4, 0, none, 0);

        PQExecutor.KeyInput[] memory bad = _inputs();
        (bad[0], bad[1]) = (bad[1], bad[0]);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(bad, 2, 0, none, 0); // ids not ascending

        bad = _inputs();
        bad[2] = bad[1];
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(bad, 2, 0, none, 0); // duplicate

        PQExecutor.KeyInput[] memory one = new PQExecutor.KeyInput[](1);
        one[0] = PQExecutor.KeyInput(address(0xdead), hex"01");
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, 0, none, 0); // verifier without code

        one[0] = PQExecutor.KeyInput(address(stateless), new bytes(257));
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, 0, none, 0); // oversized public key

        pq.configure(k, 2, 0, none, 0);
        assertEq(pq.getKeys(address(this)).length, 3);
    }

    // ───────── Timelock fit, cancels, hybrid, lockdown (as HashSigExecutor) ─────────

    function test_timelock_walletDelayApplies() public {
        Multisig w = _deployWith(_inputs(), 2, 2 days, 0);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _two(d, 0, 0, 1, 0), "");
        assertEq(pq.queued(address(w), d), block.timestamp + 2 days);
        vm.warp(block.timestamp + 2 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        assertEq(address(sink).balance, 1);
    }

    function test_cancel_and_notQueued() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days, 0);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _two(d, 0, 0, 1, 0), "");
        bytes32 c = pq.getCancelHash(address(w), d);
        pq.cancel(address(w), d, _two(c, 1, 1, 2, 0), "");
        assertEq(pq.queued(address(w), d), 0);
        PQExecutor.Sig[] memory again = _two(c, 0, 1, 2, 1);
        vm.expectRevert(PQExecutor.NotQueued.selector);
        pq.cancel(address(w), d, again, "");
    }

    function test_cancelWallet_stopsEcdsaQueuedDrain() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days, 0);
        uint32 n0 = w.nonce();
        w.execute(address(sink), 5 ether, "", _ecdsa(w, address(sink), 5 ether, ""));
        bytes32 drain = w.getTransactionHash(address(sink), 5 ether, "", n0);
        pq.cancelWallet(address(w), drain, _two(pq.getCancelWalletHash(address(w), drain), 0, 0, 2, 0), "");
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
        w.executeQueued(address(sink), 5 ether, "", n0);
    }

    function _ecdsaSet() internal pure returns (address[] memory a) {
        a = new address[](2);
        (a[0], a[1]) = vm.addr(0xE1) < vm.addr(0xE2) ? (vm.addr(0xE1), vm.addr(0xE2)) : (vm.addr(0xE2), vm.addr(0xE1));
    }

    function _ecdsaSigs(bytes32 digest) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) =
            vm.addr(0xE1) < vm.addr(0xE2) ? (uint256(0xE1), uint256(0xE2)) : (uint256(0xE2), uint256(0xE1));
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(x, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(y, digest);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    /// @dev Hybrid + lockdown: the wallet's owners cannot act alone, and the
    /// post-quantum half alone or the ECDSA half alone moves nothing.
    function test_hybrid_withLockdown() public {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, 0, _ecdsaSet(), uint16(2)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);

        // Lockdown: the module becomes the sole owner at threshold 1.
        address[] memory o = _owners();
        address[] memory bt = new address[](4);
        uint256[] memory bv = new uint256[](4);
        bytes[] memory bd = new bytes[](4);
        for (uint256 i; i < 4; ++i) {
            bt[i] = address(w);
        }
        bd[0] = abi.encodeCall(Multisig.addOwner, (address(pq)));
        bd[1] = abi.encodeCall(Multisig.setThreshold, (1));
        bd[2] = abi.encodeCall(Multisig.removeOwner, (o[0], o[1]));
        bd[3] = abi.encodeCall(Multisig.removeOwner, (address(pq), o[0]));
        bytes memory lock = abi.encodeCall(Multisig.batch, (bt, bv, bd));
        bytes32 d = _digest(w, address(w), 0, lock);
        pq.execute(address(w), address(w), 0, lock, _two(d, 0, 0, 1, 0), _ecdsaSigs(d));
        assertEq(w.getOwners()[0], address(pq));

        bytes memory sig = _ecdsa(w, address(sink), 1, "");
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", sig);

        d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 1, 1, 1);
        bytes memory e = _ecdsaSigs(d);
        PQExecutor.Sig[] memory none;
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", none, e);
        pq.execute(address(w), address(sink), 1, "", s, e);
        assertEq(address(sink).balance, 1);
    }

    /// @dev Digests are the module's own: distinct from HashSigExecutor's and
    /// from the wallet's, so nothing replays between them.
    function test_digestsAreDistinct() public {
        Multisig w = _deploy();
        HashSigExecutor v1 = new HashSigExecutor();
        bytes32 a = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        assertTrue(a != v1.getExecuteHash(address(w), address(sink), 1, "", 0));
        assertTrue(a != w.getTransactionHash(address(sink), 1, "", 0));
        assertTrue(a != pq.getCancelHash(address(w), a));
        assertTrue(pq.getCancelHash(address(w), a) != pq.getCancelWalletHash(address(w), a));
    }

    function test_gas_wotsTwoOfThree() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        uint256 g = gasleft();
        pq.execute(address(w), address(sink), 1, "", s, "");
        g -= gasleft();
        emit log_named_uint("PQExecutor execute, 2-of-3 WOTS (excl. calldata)", g);
    }
}
