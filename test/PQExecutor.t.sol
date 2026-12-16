// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import "../src/Multisig.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";
import {IPQVerifier, STATELESS} from "../src/mods/interfaces/IPQVerifier.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";
import {SlhDsaSha2_128sVerifier} from "../src/mods/verifiers/SlhDsaSha2_128sVerifier.sol";

/// @dev A stand-in stateless scheme: valid iff the signature is
/// keccak256(publicKey, digest). Lets the executor's stateless path and
/// mixed-scheme wallets be tested independently of any real scheme.
contract MockStatelessVerifier is IPQVerifier {
    function validKey(bytes calldata) external pure returns (bool) {
        return true;
    }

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
    function validKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes32, bytes calldata signature) external pure returns (bool, uint256) {
        // Empty input is configure's probe; anything else is "valid at index 5".
        return signature.length == 0 ? (false, 0) : (true, 5);
    }
}

/// @dev Answers configure's probe with "valid": refused as a verifier.
contract MockAlwaysTrue is IPQVerifier {
    function validKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool, uint256) {
        return (true, 1);
    }
}

/// @dev Different bytecode from WotsXmssVerifier, for the code-change test.
contract WotsXmssVerifierTwin is WotsXmssVerifier {
    function twin() external pure returns (uint256) {
        return 2;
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

    uint48 constant FOREVER = type(uint48).max;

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

    function _deployWith(PQExecutor.KeyInput[] memory keys, uint16 threshold, uint32 walletDelay)
        internal
        returns (Multisig w)
    {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (keys, threshold, new address[](0), uint16(0)));
        w = Multisig(
            payable(factory.createWithCalls(_owners(), walletDelay, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 10 ether);
    }

    function _deploy() internal returns (Multisig) {
        return _deployWith(_inputs(), 2, 0);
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

    function _nonce(Multisig w) internal view returns (uint32 n) {
        (, n,,) = pq.configs(address(w));
    }

    function _epoch(Multisig w) internal view returns (uint32 e) {
        (,, e,) = pq.configs(address(w));
    }

    function _digest(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes32) {
        return pq.getExecuteHash(address(w), to, value, data, _nonce(w), _epoch(w), FOREVER, 0);
    }

    function _noHashes() internal pure returns (bytes32[] memory) {}

    function _sorted(bytes32[] memory a) internal pure returns (bytes32[] memory) {
        for (uint256 i; i < a.length; ++i) {
            for (uint256 j = i + 1; j < a.length; ++j) {
                if (a[i] > a[j]) (a[i], a[j]) = (a[j], a[i]);
            }
        }
        return a;
    }

    function _one(bytes32 h) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](1);
        a[0] = h;
    }

    function _ecdsa(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes memory) {
        bytes32 hash = w.getTransactionHash(to, value, data, w.nonce());
        (uint256 a, uint256 b) = owner1 < owner2 ? (pk1, pk2) : (pk2, pk1);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(a, hash);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(b, hash);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    /// @dev Owners queue `n` wallet transfers through the wallet's own timelock.
    function _ownerQueue(Multisig w, uint256 n) internal returns (bytes32[] memory hashes, uint32[] memory nonces) {
        hashes = new bytes32[](n);
        nonces = new uint32[](n);
        for (uint256 i; i < n; ++i) {
            nonces[i] = w.nonce();
            w.execute(address(sink), 1 ether + i, "", _ecdsa(w, address(sink), 1 ether + i, ""));
            hashes[i] = w.getTransactionHash(address(sink), 1 ether + i, "", nonces[i]);
        }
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
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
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
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        vm.expectRevert(PQExecutor.InvalidSig.selector); // nonce moved
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
    }

    function test_execute_revertOneTimeReused() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        d = _digest(w, address(sink), 2, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 1, 1, 0); // key 1 reuses leaf 0
        vm.expectRevert(PQExecutor.OneTimeUsed.selector);
        pq.execute(address(w), address(sink), 2, "", FOREVER, 0, s, "");
    }

    function test_execute_revertBadSigs() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 2, "", FOREVER, 0, s, ""); // wrong message
        s = _two(d, 0, 0, 0, 1);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, ""); // same key twice
        s = _two(d, 1, 0, 0, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, ""); // descending
        PQExecutor.Sig[] memory one = new PQExecutor.Sig[](1);
        one[0] = _wotsSig(0, 0, d);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, one, ""); // too few
    }

    function test_execute_failureBurnsNothing() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        s[1].signature[100] = bytes1(uint8(s[1].signature[100]) ^ 1);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        assertFalse(pq.isUsed(pq.getKeys(address(w))[0].id, 0));
    }

    /// @dev The burn is the executor's: a verifier that always names index 5
    /// still cannot get index 5 past the bitmap twice.
    function test_execute_burnIsPerKeyAndEnforced() public {
        MockFixedIndexVerifier fixedV = new MockFixedIndexVerifier();
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(fixedV), hex"01");
        Multisig w = _deployWith(k, 1, 0);
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
        s[0] = PQExecutor.Sig(0, hex"01");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        vm.expectRevert(PQExecutor.OneTimeUsed.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
    }

    // ───────── Freshness: deadline, epoch, grace (audit L-1, L-2, L-3) ─────────

    function test_deadline_expiredBundleRefused() public {
        Multisig w = _deploy();
        uint48 deadline = uint48(block.timestamp + 1 hours);
        bytes32 d = pq.getExecuteHash(address(w), address(sink), 1, "", 0, _epoch(w), deadline, 0);
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        vm.warp(block.timestamp + 1 hours + 1);
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.Expired.selector, uint256(deadline)));
        pq.execute(address(w), address(sink), 1, "", deadline, 0, s, "");
        vm.warp(block.timestamp - 2);
        pq.execute(address(w), address(sink), 1, "", deadline, 0, s, "");
        assertEq(address(sink).balance, 1);
    }

    /// @dev Signatures gathered under one key set die when it is reconfigured,
    /// even if the nonce has not moved (the wallet path keeps it).
    function test_epoch_reconfigureKillsOutstandingSignatures() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        // Reconfigure through the wallet (an ECDSA-owner path, which leaves the nonce).
        vm.prank(address(w));
        pq.configure(_inputs(), 2, new address[](0), 0);
        assertEq(_nonce(w), 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
    }

    function test_epoch_reconfigureKillsQueuedEntries() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        vm.prank(address(w));
        pq.configure(_inputs(), 2, new address[](0), 0);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(PQExecutor.StaleEpoch.selector);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
    }

    function test_grace_matureEntryExpires() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        uint256 eta = block.timestamp + 1 days;
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.NotReady.selector, eta));
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
        vm.warp(eta + pq.GRACE() + 1);
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.Expired.selector, eta + pq.GRACE()));
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
        vm.warp(eta + pq.GRACE());
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
        assertEq(address(sink).balance, 1);
    }

    function test_executeQueued_notQueuedIsDistinct() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        vm.expectRevert(PQExecutor.NotQueued.selector);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
    }

    // ───────── Stateless and mixed schemes ─────────

    function _statelessSig(uint256 keyIndex, bytes memory pk, bytes32 d) internal pure returns (PQExecutor.Sig memory) {
        return PQExecutor.Sig(keyIndex, abi.encode(keccak256(abi.encode(pk, d))));
    }

    function test_stateless_executesAndBurnsNothing() public {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(stateless), hex"aa");
        Multisig w = _deployWith(k, 1, 0);
        for (uint256 i; i < 3; ++i) {
            bytes32 d = _digest(w, address(sink), 1, "");
            PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
            s[0] = _statelessSig(0, hex"aa", d);
            pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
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
        Multisig w = _deployWith(k, 2, 0);

        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](2);
        HashSigExecutor.Sig memory ws = HashSigSigner.sign(signers[0], 0, 0, d);
        PQExecutor.Sig memory wsig = PQExecutor.Sig(aFirst ? 0 : 1, abi.encode(ws.leaf, ws.r, ws.chain, ws.path));
        PQExecutor.Sig memory ssig = _statelessSig(aFirst ? 1 : 0, hex"bb", d);
        (s[0], s[1]) = aFirst ? (wsig, ssig) : (ssig, wsig);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        assertEq(address(sink).balance, 1);
    }

    // ───────── Configure ─────────

    function test_configure_validation() public {
        PQExecutor.KeyInput[] memory k = _inputs();
        address[] memory none = new address[](0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 0, none, 0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 4, none, 0);

        PQExecutor.KeyInput[] memory bad = _inputs();
        (bad[0], bad[1]) = (bad[1], bad[0]);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(bad, 2, none, 0); // ids not ascending

        bad = _inputs();
        bad[2] = bad[1];
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(bad, 2, none, 0); // duplicate

        PQExecutor.KeyInput[] memory one = new PQExecutor.KeyInput[](1);
        one[0] = PQExecutor.KeyInput(address(0xdead), hex"01");
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, none, 0); // verifier without code

        one[0] = PQExecutor.KeyInput(address(stateless), new bytes(257));
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, none, 0); // oversized public key

        pq.configure(k, 2, none, 0);
        assertEq(pq.getKeys(address(this)).length, 3);
        (,, uint32 e,) = pq.configs(address(this));
        assertEq(e, 1);
        pq.configure(k, 2, none, 0);
        (,, e,) = pq.configs(address(this));
        assertEq(e, 2, "configure bumps the epoch");
    }

    /// @dev Audit L-9: the constructor refuses a guard-marked address.
    function test_constructor_refusesGuardAddress() public {
        bytes32 initHash = keccak256(type(PQExecutor).creationCode);
        bytes32 salt;
        for (uint256 i;; ++i) {
            salt = bytes32(i);
            if (uint160(vm.computeCreate2Address(salt, initHash, address(this))) & 0xFFFF == 0x1111) break;
        }
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        new PQExecutor{salt: salt}();
    }

    // ───────── Timelock fit (audit M-1) ─────────

    /// @dev The wallet's delay is the only delay.
    function test_timelock_walletDelayApplies() public {
        Multisig w = _deployWith(_inputs(), 2, 2 days);
        assertEq(pq.effectiveDelay(address(w)), 2 days);
        uint32 e = _epoch(w);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        assertEq(pq.queued(address(w), d), block.timestamp + 2 days);
        vm.warp(block.timestamp + 2 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
        assertEq(address(sink).balance, 1);
    }

    /// @dev Audit M-1: the wallet can no longer cancel the module's queue
    /// without signatures — that route let ECDSA owners outrun the signers.
    function test_timelock_walletCannotCancelWithoutSignatures() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        PQExecutor.Sig[] memory none;
        vm.prank(address(w));
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.cancel(address(w), _one(d), FOREVER, none, "");
    }

    // ───────── Batch cancels (audit H-1, L-4) ─────────

    function test_cancel_batchSkipsGoneEntries() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        bytes32 d0 = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d0, 0, 0, 1, 0), "");
        bytes32 d1 = _digest(w, address(sink), 2, "");
        pq.execute(address(w), address(sink), 2, "", FOREVER, 0, _two(d1, 0, 1, 1, 1), "");
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0); // d0 is gone

        bytes32[] memory hs = new bytes32[](3);
        (hs[0], hs[1], hs[2]) = (d0, d1, keccak256("never queued"));
        uint256 n =
            pq.cancel(address(w), hs, FOREVER, _two(pq.getCancelHash(address(w), hs, e, FOREVER), 1, 2, 2, 0), "");
        assertEq(n, 1);
        assertEq(pq.queued(address(w), d1), 0);
    }

    /// @dev A late cancel still verifies and burns, so its published
    /// signatures cannot be left on unburned one-time keys.
    function test_cancel_lateCancelStillBurns() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        bytes32 h = keccak256("gone");
        uint256 n = pq.cancel(
            address(w), _one(h), FOREVER, _two(pq.getCancelHash(address(w), _one(h), e, FOREVER), 0, 4, 1, 4), ""
        );
        assertEq(n, 0);
        assertTrue(pq.isUsed(pq.getKeys(address(w))[0].id, 4));
    }

    /// @dev Audit H-1: many owner-queued wallet entries, one bundle.
    function test_cancelWallet_batch() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        (bytes32[] memory hashes, uint32[] memory nonces) = _ownerQueue(w, 5);
        bytes32[] memory list = new bytes32[](6);
        for (uint256 i; i < 5; ++i) {
            list[i] = hashes[i];
        }
        list[5] = keccak256("not queued");
        list = _sorted(list);
        uint256 n = pq.cancelWallet(
            address(w),
            list,
            FOREVER,
            _two(pq.getCancelWalletHash(address(w), list, _epoch(w), FOREVER), 0, 0, 2, 0),
            ""
        );
        assertEq(n, 5);
        vm.warp(block.timestamp + 1 days);
        for (uint256 i; i < 5; ++i) {
            assertEq(w.queued(hashes[i]), 0);
            vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
            w.executeQueued(address(sink), 1 ether + i, "", nonces[i]);
        }
    }

    // ───────── lockWallet (audit H-1, M-1) ─────────

    function test_lockWallet_immediate() public {
        Multisig w = _deployWith(_inputs(), 2, 7 days);
        (bytes32[] memory pending,) = _ownerQueue(w, 2);
        _sorted(pending); // the wallet-queue list must be strictly ascending
        pq.lockWallet(
            address(w),
            _noHashes(),
            FOREVER,
            _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER), 0, 0, 1, 0),
            ""
        );
        address[] memory o = w.getOwners();
        assertEq(o.length, 1);
        assertEq(o[0], address(pq));
        assertEq(w.threshold(), 1);
        assertEq(_nonce(w), 0, "lock does not consume the execute nonce");

        // The owners cannot queue more...
        bytes memory sig = _ecdsa(w, address(sink), 1, "");
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", sig);
        // ...and what they queued before is cleared in one bundle.
        uint256 n = pq.cancelWallet(
            address(w),
            pending,
            FOREVER,
            _two(pq.getCancelWalletHash(address(w), pending, _epoch(w), FOREVER), 0, 1, 1, 1),
            ""
        );
        assertEq(n, 2);
    }

    function test_lockWallet_refusals() public {
        Multisig w = _deploy();
        bytes32 lh = pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER);
        PQExecutor.Sig[] memory bad = _two(lh, 0, 0, 0, 1);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER, bad, "");
        pq.lockWallet(address(w), _noHashes(), FOREVER, _two(lh, 0, 0, 1, 0), "");
        // The same bundle again is spent: a lock runs once.
        PQExecutor.Sig[] memory again = _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER), 0, 1, 1, 1);
        vm.expectRevert(PQExecutor.Spent.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER, again, "");
        // A fresh bundle on a wallet already locked is refused as such.
        PQExecutor.Sig[] memory fresh =
            _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER - 1), 0, 2, 1, 2);
        vm.expectRevert(PQExecutor.AlreadyLocked.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER - 1, fresh, "");
    }

    // ───────── Hybrid ─────────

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

    /// @dev Hybrid + immediate lockdown: the wallet's owners cannot act alone,
    /// and neither half alone moves funds — nor locks the wallet.
    function test_hybrid_withLockWallet() public {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, _ecdsaSet(), uint16(2)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);

        bytes32 lh = pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER);
        PQExecutor.Sig[] memory ls = _two(lh, 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER, ls, "");
        pq.lockWallet(address(w), _noHashes(), FOREVER, ls, _ecdsaSigs(lh));
        assertEq(w.getOwners()[0], address(pq));

        bytes memory sig = _ecdsa(w, address(sink), 1, "");
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", sig);

        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 1, 1, 1);
        bytes memory e = _ecdsaSigs(d);
        PQExecutor.Sig[] memory none;
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, none, e);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, e);
        assertEq(address(sink).balance, 1);
    }

    // ───────── Internal review round 2 ─────────

    /// @dev F-1: hybrid signers that are smart accounts approve the digest on
    /// chain and take v = 0 slots — any number of them, not just the sender.
    function test_review_twoSmartAccountEcdsaSigners() public {
        address sa1 = address(new PQSink());
        address sa2 = address(new PQSink());
        address[] memory set = new address[](2);
        (set[0], set[1]) = sa1 < sa2 ? (sa1, sa2) : (sa2, sa1);
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, set, uint16(2)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);

        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        bytes memory e = abi.encodePacked(
            bytes32(uint256(uint160(set[0]))),
            bytes32(0),
            uint8(0),
            bytes32(uint256(uint160(set[1]))),
            bytes32(0),
            uint8(0)
        );
        vm.expectRevert(PQExecutor.InvalidSig.selector); // not yet approved
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, e);
        vm.prank(set[0]);
        pq.approveEcdsa(address(w), d, true);
        vm.prank(set[1]);
        pq.approveEcdsa(address(w), d, true);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, e);
        assertEq(address(sink).balance, 1);
    }

    /// @dev An approval is for one wallet and one digest only.
    function test_review_ecdsaApprovalIsScoped() public {
        address sa = address(new PQSink());
        address[] memory set = new address[](1);
        set[0] = sa;
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, set, uint16(1)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);
        bytes32 d = _digest(w, address(sink), 1, "");
        vm.prank(sa);
        pq.approveEcdsa(address(w), keccak256("another digest"), true);
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        bytes memory e = abi.encodePacked(bytes32(uint256(uint160(sa))), bytes32(0), uint8(0));
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, e);
    }

    /// @dev F-3: lockWallet still works when the module is already a co-owner.
    function test_review_lockWalletWithModuleAsCoOwner() public {
        Multisig w = _deploy();
        vm.prank(address(w));
        w.addOwner(address(pq)); // as a queued owner action would
        pq.lockWallet(
            address(w),
            _noHashes(),
            FOREVER,
            _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER), 0, 0, 1, 0),
            ""
        );
        address[] memory o = w.getOwners();
        assertEq(o.length, 1);
        assertEq(o[0], address(pq));
        assertEq(w.threshold(), 1);
        // The same bundle again is spent: a lock runs once.
        PQExecutor.Sig[] memory again = _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER), 0, 1, 1, 1);
        vm.expectRevert(PQExecutor.Spent.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER, again, "");
        // A fresh bundle on a wallet already locked is refused as such.
        PQExecutor.Sig[] memory fresh =
            _two(pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER - 1), 0, 2, 1, 2);
        vm.expectRevert(PQExecutor.AlreadyLocked.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER - 1, fresh, "");
    }

    /// @dev EIP-7702 accounts cannot be locked down: the EOA key stays in control.
    function test_review_lockRefusesDelegatedAccount() public {
        address eoa = address(0x7702);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(0xBEEF)));
        // It cannot configure the module (Delegated), so it can never be locked.
        vm.prank(eoa);
        vm.expectRevert(PQExecutor.Delegated.selector);
        pq.configure(_inputs(), 2, new address[](0), 0);
        vm.prank(eoa);
        vm.expectRevert(PQExecutor.NotConfigured.selector);
        pq.lockSelf(new bytes32[](0));
    }

    /// @dev F-4: no threshold a single transaction cannot carry.
    function test_review_thresholdCapped() public {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](13);
        for (uint256 i; i < 13; ++i) {
            k[i] = PQExecutor.KeyInput(address(stateless), abi.encodePacked(i));
        }
        for (uint256 i; i < 13; ++i) {
            for (uint256 j = i + 1; j < 13; ++j) {
                if (
                    keccak256(abi.encode(k[i].verifier, k[i].publicKey))
                        > keccak256(abi.encode(k[j].verifier, k[j].publicKey))
                ) {
                    (k[i], k[j]) = (k[j], k[i]);
                }
            }
        }
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 13, new address[](0), 0);
        pq.configure(k, 12, new address[](0), 0);
    }

    /// @dev Duplicates in a wallet-cancel list count once.
    /// @dev Audit round 2, M-2: wallet-cancel lists are strictly ascending, so
    /// duplicates and disorder are refused and de-duplication is linear.
    function test_audit2_cancelWalletListMustAscend() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        (bytes32[] memory hashes,) = _ownerQueue(w, 2);
        bytes32[] memory dup = new bytes32[](2);
        (dup[0], dup[1]) = (hashes[0], hashes[0]);
        PQExecutor.Sig[] memory s1 = _two(pq.getCancelWalletHash(address(w), dup, _epoch(w), FOREVER), 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.cancelWallet(address(w), dup, FOREVER, s1, "");
        bytes32[] memory desc = _sorted(hashes);
        (desc[0], desc[1]) = (desc[1], desc[0]);
        PQExecutor.Sig[] memory s2 = _two(pq.getCancelWalletHash(address(w), desc, _epoch(w), FOREVER), 0, 1, 1, 1);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.cancelWallet(address(w), desc, FOREVER, s2, "");
    }

    /// @dev Verifier review L-1: one public key behind two verifier copies is
    /// refused, so one signature cannot fill two slots.
    function test_review_samePublicKeyTwiceRefused() public {
        WotsXmssVerifier twin = new WotsXmssVerifier();
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](2);
        PQExecutor.KeyInput memory a = inputs[0];
        PQExecutor.KeyInput memory b = PQExecutor.KeyInput(address(twin), inputs[0].publicKey);
        (k[0], k[1]) = keccak256(abi.encode(a.verifier, a.publicKey)) < keccak256(abi.encode(b.verifier, b.publicKey))
            ? (a, b)
            : (b, a);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 2, new address[](0), 0);
    }

    // ───────── External audit, round 2 ─────────

    function _lockNow(Multisig w, bytes32[] memory pending, uint256 la, uint256 lb) internal {
        bytes32 lh = pq.getLockHash(address(w), pending, _epoch(w), FOREVER);
        pq.lockWallet(address(w), pending, FOREVER, _two(lh, 0, la, 1, lb), "");
    }

    /// @dev M-1 (a): lockdown and clearing the wallet queue are one transaction.
    function test_audit2_lockCancelsPendingAtomically() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        (bytes32[] memory hashes, uint32[] memory nonces) = _ownerQueue(w, 2);
        _lockNow(w, _sorted(hashes), 0, 0);
        assertEq(w.getOwners()[0], address(pq));
        vm.warp(block.timestamp + 1 days);
        for (uint256 i; i < 2; ++i) {
            assertEq(w.queued(hashes[i]), 0);
            vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
            w.executeQueued(address(sink), 1 ether + i, "", nonces[i]);
        }
    }

    function test_audit2_lockListMustAscend() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        (bytes32[] memory hashes,) = _ownerQueue(w, 2);
        bytes32[] memory desc = _sorted(hashes);
        (desc[0], desc[1]) = (desc[1], desc[0]);
        bytes32 lh = pq.getLockHash(address(w), desc, _epoch(w), FOREVER);
        PQExecutor.Sig[] memory s = _two(lh, 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.lockWallet(address(w), desc, FOREVER, s, "");
    }

    /// @dev M-1 (b) / L-12: with the executor changed away from it (a surviving
    /// entry, or a mistake), a locked wallet still acts through the module as
    /// its sole owner — and can put the executor back.
    function test_audit2_recoveryThroughOwnerPath() public {
        Multisig w = _deploy();
        _lockNow(w, _noHashes(), 0, 0);
        vm.prank(address(w));
        w.setExecutor(address(0));
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 1, 1, 1), "");
        assertEq(address(sink).balance, 1);
        bytes memory fix = abi.encodeCall(Multisig.setExecutor, (address(pq)));
        d = _digest(w, address(w), 0, fix);
        pq.execute(address(w), address(w), 0, fix, FOREVER, 0, _two(d, 0, 2, 1, 2), "");
        assertEq(w.executor(), address(pq));
    }

    /// @dev L-1: the signed deadline also bounds release, to deadline + delay.
    function test_audit2_releaseBoundedByDeadline() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        uint48 deadline = uint48(block.timestamp + 1 hours);
        bytes32 d = pq.getExecuteHash(address(w), address(sink), 1, "", 0, e, deadline, 0);
        pq.execute(address(w), address(sink), 1, "", deadline, 0, _two(d, 0, 0, 1, 0), "");
        uint256 last = uint256(deadline) + 1 days;
        assertEq(pq.queuedUntil(address(w), d), last);
        assertEq(pq.queued(address(w), d), block.timestamp + 1 days);
        vm.warp(last + 1);
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.Expired.selector, last));
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, deadline, 0);
        vm.warp(last);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, deadline, 0);
        assertEq(address(sink).balance, 1);
    }

    /// @dev L-2: a lock bundle expires, and never consumes the execute nonce.
    function test_audit2_lockBundleExpires() public {
        Multisig w = _deploy();
        uint48 deadline = uint48(block.timestamp + 1 hours);
        bytes32 lh = pq.getLockHash(address(w), _noHashes(), _epoch(w), deadline);
        PQExecutor.Sig[] memory s = _two(lh, 0, 0, 1, 0);
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.Expired.selector, uint256(deadline)));
        pq.lockWallet(address(w), _noHashes(), deadline, s, "");
        assertEq(_nonce(w), 0);
    }

    /// @dev L-3: a wallet with no configuration here cannot be locked.
    function test_audit2_lockSelfNeedsConfiguration() public {
        Multisig w = Multisig(payable(factory.create(_owners(), 0, 2, address(pq), nextSalt++)));
        vm.prank(address(w));
        vm.expectRevert(PQExecutor.NotConfigured.selector);
        pq.lockSelf(_noHashes());
    }

    /// @dev L-4: deconfigure clears keys and thresholds and kills old entries.
    function test_audit2_deconfigure() public {
        Multisig w = _deployWith(_inputs(), 2, 1 days);
        uint32 e = _epoch(w);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _two(d, 0, 0, 1, 0), "");
        vm.prank(address(w));
        pq.deconfigure();
        assertEq(pq.getKeys(address(w)).length, 0);
        (uint16 t,, uint32 e2, uint16 et) = pq.configs(address(w));
        assertEq(t, 0);
        assertEq(et, 0);
        assertEq(e2, e + 1);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(PQExecutor.StaleEpoch.selector);
        pq.executeQueued(address(w), address(sink), 1, "", 0, e, FOREVER, 0);
    }

    /// @dev L-9: a v = 0 slot needs the signer's approval of this digest; being
    /// the caller is not enough (a forwarding contract signer gains nothing).
    function test_audit2_senderSlotNeedsApproval() public {
        address sa = address(new PQSink());
        address[] memory set = new address[](1);
        set[0] = sa;
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, set, uint16(1)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        bytes memory e = abi.encodePacked(bytes32(uint256(uint160(sa))), bytes32(0), uint8(0));
        vm.prank(sa);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, e);
    }

    /// @dev L-10: a verifier whose code changes stops verifying.
    function test_audit2_verifierCodeChangeStopsVerifying() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        vm.etch(address(wots), address(new WotsXmssVerifierTwin()).code);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
    }

    /// @dev L-10 / L-11: delegated, silent and always-true verifiers are refused.
    function test_audit2_badVerifiersRefused() public {
        address[] memory none = new address[](0);
        PQExecutor.KeyInput[] memory one = new PQExecutor.KeyInput[](1);
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(wots)));
        one[0] = PQExecutor.KeyInput(delegated, hex"01");
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, none, 0);
        one[0] = PQExecutor.KeyInput(address(sink), hex"01"); // answers nothing
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, none, 0);
        one[0] = PQExecutor.KeyInput(address(new MockAlwaysTrue()), hex"01");
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(one, 1, none, 0);
    }

    /// @dev L-12: a locked wallet regains ERC-1271 through approveWallet.
    function test_audit2_approveWalletRestoresErc1271() public {
        Multisig w = _deploy();
        _lockNow(w, _noHashes(), 0, 0);
        bytes32 msgHash = keccak256("order");
        bytes32 safe = keccak256(
            abi.encodePacked(
                "\x19\x01", w.DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256("SafeMessage(bytes32 hash)"), msgHash))
            )
        );
        bytes memory slot = abi.encodePacked(bytes32(uint256(uint160(address(pq)))), bytes32(0), uint8(0));
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.isValidSignature(msgHash, slot);
        bytes32 ad = pq.getApproveWalletHash(address(w), safe, true, _nonce(w), _epoch(w), FOREVER);
        pq.approveWallet(address(w), safe, true, FOREVER, _two(ad, 0, 1, 1, 1), "");
        assertEq(w.isValidSignature(msgHash, slot), bytes4(0x1626ba7e));
        assertEq(_nonce(w), 1, "approveWallet consumes the nonce");
    }

    /// @dev I-8: only low-s ECDSA signatures count.
    function test_audit2_highSRejected() public {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        address[] memory set = new address[](1);
        set[0] = vm.addr(0xE1);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_inputs(), 2, set, uint16(1)));
        Multisig w = Multisig(
            payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 1 ether);
        bytes32 d = _digest(w, address(sink), 1, "");
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(0xE1, d);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory high = abi.encodePacked(r, bytes32(n - uint256(sg)), v == 27 ? uint8(28) : uint8(27));
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, high);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, abi.encodePacked(r, sg, v));
        assertEq(address(sink).balance, 1);
    }

    /// @dev Digests are the module's own and each action's typehash differs.
    function test_digestsAreDistinct() public {
        Multisig w = _deploy();
        HashSigExecutor v1 = new HashSigExecutor();
        bytes32 a = _digest(w, address(sink), 1, "");
        assertTrue(a != v1.getExecuteHash(address(w), address(sink), 1, "", 0));
        assertTrue(a != w.getTransactionHash(address(sink), 1, "", 0));
        bytes32 c = pq.getCancelHash(address(w), _one(a), 1, FOREVER);
        assertTrue(a != c);
        assertTrue(c != pq.getCancelWalletHash(address(w), _one(a), 1, FOREVER));
        assertTrue(c != pq.getLockHash(address(w), _one(a), 1, FOREVER));
    }

    function test_gas_wotsTwoOfThree() public {
        Multisig w = _deploy();
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _two(d, 0, 0, 1, 0);
        uint256 g = gasleft();
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        g -= gasleft();
        emit log_named_uint("PQExecutor execute, 2-of-3 WOTS (excl. calldata)", g);
    }

    // ───────── Second-round fixes (Mythos review) ─────────

    function _statelessWallet(uint32 walletDelay) internal returns (Multisig w) {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(stateless), hex"aa");
        w = _deployWith(k, 1, walletDelay);
    }

    function _sig1(bytes32 d) internal pure returns (PQExecutor.Sig[] memory s) {
        s = new PQExecutor.Sig[](1);
        s[0] = _statelessSig(0, hex"aa", d);
    }

    /// The signed gas floor holds on immediate execution and on release.
    function test_mythos_gasFloor() public {
        Multisig w = _statelessWallet(0);
        bytes32 d = pq.getExecuteHash(address(w), address(sink), 1, "", 0, _epoch(w), FOREVER, 1_000_000);
        vm.expectRevert(PQExecutor.LowGas.selector);
        pq.execute{gas: 400_000}(address(w), address(sink), 1, "", FOREVER, 1_000_000, _sig1(d), "");
        pq.execute{gas: 2_000_000}(address(w), address(sink), 1, "", FOREVER, 1_000_000, _sig1(d), "");
        assertEq(address(sink).balance, 1);

        Multisig q = _statelessWallet(1 days);
        uint32 e = _epoch(q);
        bytes32 dq = pq.getExecuteHash(address(q), address(sink), 2, "", 0, e, FOREVER, 800_000);
        pq.execute(address(q), address(sink), 2, "", FOREVER, 800_000, _sig1(dq), "");
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(PQExecutor.LowGas.selector);
        pq.executeQueued{gas: 300_000}(address(q), address(sink), 2, "", 0, e, FOREVER, 800_000);
        pq.executeQueued{gas: 2_000_000}(address(q), address(sink), 2, "", 0, e, FOREVER, 800_000);
        assertEq(address(sink).balance, 3);
    }

    /// A cancel revokes a signed bundle nobody has submitted yet, and the
    /// nonce is not stuck behind it.
    function test_mythos_cancelRevokesUnsubmittedBundle() public {
        Multisig w = _statelessWallet(0);
        bytes32 d = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory s = _sig1(d);
        bytes32[] memory list = _one(d);
        bytes32 c = pq.getCancelHash(address(w), list, _epoch(w), FOREVER);
        vm.expectEmit(true, true, false, false, address(pq));
        emit PQExecutor.Revoked(address(w), d);
        assertEq(pq.cancel(address(w), list, FOREVER, _sig1(c), ""), 0);
        assertTrue(pq.spent(address(w), d));
        vm.expectRevert(PQExecutor.Spent.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, s, "");
        // A different bundle at the same nonce still goes through.
        bytes32 d2 = _digest(w, address(sink), 2, "");
        pq.execute(address(w), address(sink), 2, "", FOREVER, 0, _sig1(d2), "");
        assertEq(address(sink).balance, 2);
    }

    /// Cancels run once and expire.
    function test_mythos_cancelOneShotAndDeadline() public {
        Multisig w = _statelessWallet(1 days);
        bytes32 d = _digest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, _sig1(d), "");
        bytes32[] memory list = _one(d);
        uint48 soon = uint48(block.timestamp + 1 hours);
        PQExecutor.Sig[] memory cs = _sig1(pq.getCancelHash(address(w), list, _epoch(w), soon));
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(abi.encodeWithSelector(PQExecutor.Expired.selector, uint256(soon)));
        pq.cancel(address(w), list, soon, cs, "");
        uint48 later = uint48(block.timestamp + 1 hours);
        cs = _sig1(pq.getCancelHash(address(w), list, _epoch(w), later));
        assertEq(pq.cancel(address(w), list, later, cs, ""), 1);
        vm.expectRevert(PQExecutor.Spent.selector);
        pq.cancel(address(w), list, later, cs, "");
        // The wallet-queue cancel is one-shot too.
        bytes32[] memory none = _one(keccak256("nothing queued"));
        PQExecutor.Sig[] memory ws = _sig1(pq.getCancelWalletHash(address(w), none, _epoch(w), later));
        assertEq(pq.cancelWallet(address(w), none, later, ws, ""), 0);
        vm.expectRevert(PQExecutor.Spent.selector);
        pq.cancelWallet(address(w), none, later, ws, "");
    }

    /// Queued carries the whole entry.
    function test_mythos_queuedEventCarriesEntry() public {
        Multisig w = _statelessWallet(1 days);
        uint32 e = _epoch(w);
        bytes memory data = hex"c0ffee";
        bytes32 d = pq.getExecuteHash(address(w), address(sink), 7, data, 0, e, FOREVER, 123_456);
        vm.expectEmit(true, true, false, true, address(pq));
        emit PQExecutor.Queued(address(w), d, block.timestamp + 1 days, address(sink), 7, data, 0, e, FOREVER, 123_456);
        pq.execute(address(w), address(sink), 7, data, FOREVER, 123_456, _sig1(d), "");
    }

    /// Keys no verifier could accept are refused at configure.
    function test_mythos_malformedKeysRefused() public {
        address[] memory none = new address[](0);
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = PQExecutor.KeyInput(address(wots), abi.encode(bytes32(uint256(1)), bytes32(uint256(2)), uint256(33)));
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 1, none, 0); // height above the verifier's maximum
        k[0] = PQExecutor.KeyInput(address(wots), hex"00112233");
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 1, none, 0); // wrong length
        SlhDsaSha2_128sVerifier slh = new SlhDsaSha2_128sVerifier();
        k[0] = PQExecutor.KeyInput(address(slh), new bytes(31));
        vm.expectRevert(PQExecutor.InvalidConfig.selector);
        pq.configure(k, 1, none, 0);
        k[0] = PQExecutor.KeyInput(address(slh), new bytes(32));
        pq.configure(k, 1, none, 0); // a well-formed key is accepted
    }

    /// A stranger registering a victim's public key under a verifier of their
    /// own must not be able to burn the victim's one-time indexes.
    function test_strangerCannotBurnAnotherKeysIndexes() public {
        PQExecutor.KeyInput[] memory k = new PQExecutor.KeyInput[](1);
        k[0] = inputs[0];
        Multisig victim = _deployWith(k, 1, 0);
        bytes32 victimId = pq.getKeys(address(victim))[0].id;
        k[0].verifier = address(new MockFixedIndexVerifier()); // accepts anything, as index 5
        Multisig attacker = _deployWith(k, 1, 0);
        PQExecutor.Sig[] memory s = new PQExecutor.Sig[](1);
        s[0] = PQExecutor.Sig(0, hex"01");
        pq.execute(address(attacker), address(sink), 0, "", FOREVER, 0, s, "");
        assertTrue(pq.isUsed(pq.getKeys(address(attacker))[0].id, 5));
        assertFalse(pq.isUsed(victimId, 5), "the victim's index is untouched");
        s[0] = _wotsSig(0, 5, _digest(victim, address(sink), 1, ""));
        pq.execute(address(victim), address(sink), 1, "", FOREVER, 0, s, "");
        assertEq(address(sink).balance, 1);
    }

    /// The lock reads the wallet back and refuses a result that is not locked.
    function test_mythos_lockChecksResult() public {
        Multisig w = _deploy();
        vm.mockCall(address(w), abi.encodeWithSignature("threshold()"), abi.encode(uint16(2)));
        bytes32 lh = pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER);
        vm.expectRevert(PQExecutor.LockFailed.selector);
        pq.lockWallet(address(w), _noHashes(), FOREVER, _two(lh, 0, 0, 1, 0), "");
    }

    /// The SLH-DSA verifier checks SHA-256 at deploy.
    function test_mythos_slhVerifierChecksSha256() public {
        SlhDsaSha2_128sVerifier slh = new SlhDsaSha2_128sVerifier();
        assertTrue(slh.validKey(new bytes(32)));
        assertFalse(slh.validKey(new bytes(33)));
        assertTrue(wots.validKey(inputs[0].publicKey));
        assertFalse(wots.validKey(new bytes(95)));
    }

    // ───────── Pre-deploy review ─────────

    function _lockStateless(Multisig w) internal {
        bytes32 lh = pq.getLockHash(address(w), _noHashes(), _epoch(w), FOREVER);
        pq.lockWallet(address(w), _noHashes(), FOREVER, _sig1(lh), "");
    }

    function test_review2_deconfigureRefusedWhileLocked() public {
        Multisig w = _statelessWallet(0);
        _lockStateless(w);
        bytes memory off = abi.encodeCall(PQExecutor.deconfigure, ());
        bytes32 d = _digest(w, address(pq), 0, off);
        PQExecutor.Sig[] memory s = _sig1(d);
        vm.expectRevert();
        pq.execute(address(w), address(pq), 0, off, FOREVER, 0, s, "");
        assertEq(pq.getKeys(address(w)).length, 1, "keys survive");
        vm.prank(address(w));
        vm.expectRevert(PQExecutor.StillLocked.selector);
        pq.deconfigure();
    }

    /// The documented migration: hand over, then disarm. The old keys are dead.
    function test_review2_migrationDisarmsOldKeys() public {
        Multisig w = _statelessWallet(0);
        _lockStateless(w);
        address next = address(0xBEEF01);
        address[] memory t = new address[](4);
        uint256[] memory v = new uint256[](4);
        bytes[] memory c = new bytes[](4);
        (t[0], t[1], t[2], t[3]) = (address(w), address(w), address(w), address(pq));
        c[0] = abi.encodeCall(Multisig.addOwner, (next));
        c[1] = abi.encodeCall(Multisig.removeOwner, (next, address(pq)));
        c[2] = abi.encodeCall(Multisig.setExecutor, (next));
        c[3] = abi.encodeCall(PQExecutor.deconfigure, ());
        bytes memory data = abi.encodeCall(Multisig.batch, (t, v, c));
        bytes32 d = _digest(w, address(w), 0, data);
        pq.execute(address(w), address(w), 0, data, FOREVER, 0, _sig1(d), "");
        assertEq(w.executor(), next);
        bytes32 steal = _digest(w, address(sink), 1, "");
        PQExecutor.Sig[] memory old = _sig1(steal);
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", FOREVER, 0, old, "");
    }

    /// The target receives at least the signed gas, whatever the calldata size,
    /// at the lowest outer gas the floor lets through.
    function test_review2_gasFloorHoldsForLargeCalldata() public {
        GasProbe probe = new GasProbe();
        uint256[4] memory sizes = [uint256(100), 32_000, 64_000, 100_000];
        for (uint256 i; i < 4; ++i) {
            _checkFloor(probe, sizes[i]);
        }
    }

    function _checkFloor(GasProbe probe, uint256 size) internal {
        Multisig w = _statelessWallet(0);
        bytes memory data = new bytes(size);
        bytes32 d = pq.getExecuteHash(address(w), address(probe), 0, data, 0, _epoch(w), FOREVER, 200_000);
        bytes memory call_ =
            abi.encodeCall(PQExecutor.execute, (address(w), address(probe), 0, data, FOREVER, 200_000, _sig1(d), ""));
        uint256 lo = 100_000;
        uint256 hi = 15_000_000;
        while (hi - lo > 2_000) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            (bool ok,) = address(pq).call{gas: mid}(call_);
            vm.revertToState(snap);
            if (ok) hi = mid;
            else lo = mid;
        }
        (bool done,) = address(pq).call{gas: hi}(call_);
        assertTrue(done);
        assertGe(probe.seen(), 200_000, "target got less than the signed floor");
    }
}

contract GasProbe {
    uint256 public seen;

    fallback() external payable {
        uint256 g = gasleft();
        seen = g;
    }
}
