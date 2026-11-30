// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import "../src/Multisig.sol";
import "../src/mods/HashSigExecutor.sol";

/// @dev Reference signer for HashSigExecutor, written from the spec in the
/// contract header rather than from its assembly. Keys are derived from a
/// secret; a real signer would also persist its next leaf index.
library HashSigSigner {
    struct Signer {
        bytes32 secret;
        bytes32 seed;
        uint8 height;
    }

    function h3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, a)
            mstore(add(m, 0x20), b)
            mstore(add(m, 0x40), c)
            r := keccak256(m, 0x60)
        }
    }

    function chainAdrs(uint256 leaf, uint256 i, uint256 step) internal pure returns (bytes32) {
        return bytes32((leaf << 64) | (i << 16) | step);
    }

    /// @dev Walks chain `i` of `leaf` from position `from` to position `to`.
    function walk(bytes32 seed, uint256 leaf, uint256 i, uint256 from, uint256 to, bytes32 x)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 s = from; s < to; ++s) {
            x = h3(seed, chainAdrs(leaf, i, s), x);
        }
        return x;
    }

    /// @dev Per-key master: keccak256(secret ‖ seed ‖ height), as dapp/hashsig.js.
    function master(Signer memory k) internal pure returns (bytes32) {
        return h3(k.secret, k.seed, bytes32(uint256(k.height)));
    }

    function secretKey(Signer memory k, uint256 leaf, uint256 i) internal pure returns (bytes32) {
        return h3(master(k), bytes32((uint256(1) << 248) | leaf), bytes32(i));
    }

    function digits(bytes32 md) internal pure returns (uint256[67] memory d) {
        uint256 csum;
        for (uint256 i; i < 64; ++i) {
            d[i] = (uint256(md) >> (252 - 4 * i)) & 15;
            csum += 15 - d[i];
        }
        d[64] = (csum >> 8) & 15;
        d[65] = (csum >> 4) & 15;
        d[66] = csum & 15;
    }

    function leafPk(Signer memory k, uint256 leaf) internal pure returns (bytes32) {
        bytes32[67] memory ends;
        for (uint256 i; i < 67; ++i) {
            ends[i] = walk(k.seed, leaf, i, 0, 15, secretKey(k, leaf, i));
        }
        return keccak256(abi.encodePacked(k.seed, bytes32((uint256(1) << 248) | (leaf << 64)), ends));
    }

    function node(bytes32 seed, uint256 level, uint256 index, bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, bytes32((uint256(2) << 248) | (level << 128) | index), l, r));
    }

    /// @dev Full tree, level 0 = leaves. Returns levels[level][index].
    function tree(Signer memory k) internal pure returns (bytes32[][] memory levels) {
        uint256 n = 1 << k.height;
        levels = new bytes32[][](k.height + 1);
        levels[0] = new bytes32[](n);
        for (uint256 j; j < n; ++j) {
            levels[0][j] = leafPk(k, j);
        }
        for (uint256 l = 1; l <= k.height; ++l) {
            n >>= 1;
            levels[l] = new bytes32[](n);
            for (uint256 j; j < n; ++j) {
                levels[l][j] = node(k.seed, l, j, levels[l - 1][2 * j], levels[l - 1][2 * j + 1]);
            }
        }
    }

    function publicKey(Signer memory k) internal pure returns (HashSigExecutor.Key memory) {
        bytes32[][] memory t = tree(k);
        return HashSigExecutor.Key(k.seed, t[k.height][0], k.height);
    }

    function sign(Signer memory k, uint256 keyIndex, uint256 leaf, bytes32 digest)
        internal
        pure
        returns (HashSigExecutor.Sig memory s)
    {
        bytes32[][] memory t = tree(k);
        bytes32 root = t[k.height][0];
        s.key = keyIndex;
        s.leaf = leaf;
        s.r = h3(master(k), bytes32((uint256(2) << 248) | leaf), digest); // deterministic randomiser
        uint256[67] memory d = digits(keccak256(abi.encode(s.r, k.seed, root, leaf, digest)));
        for (uint256 i; i < 67; ++i) {
            s.chain[i] = walk(k.seed, leaf, i, 0, d[i], secretKey(k, leaf, i));
        }
        s.path = new bytes32[](k.height);
        uint256 idx = leaf;
        for (uint256 l; l < k.height; ++l) {
            s.path[l] = t[l][idx ^ 1];
            idx >>= 1;
        }
    }
}

contract Sink {
    fallback() external payable {}
}

contract HashSigExecutorTest is Test {
    using HashSigSigner for HashSigSigner.Signer;

    MultisigFactory factory;
    HashSigExecutor pq;
    Sink sink;

    uint256 pk1 = 0xA1;
    uint256 pk2 = 0xB2;
    address owner1;
    address owner2;

    uint8 constant HEIGHT = 3; // 8 one-time signatures per key

    // Signers sorted by root at setUp, so index i matches the configured key list.
    HashSigSigner.Signer[3] signers;
    HashSigExecutor.Key[3] keys;

    uint256 nextSalt;

    function setUp() public {
        owner1 = vm.addr(pk1);
        owner2 = vm.addr(pk2);
        factory = new MultisigFactory();
        pq = new HashSigExecutor();
        sink = new Sink();

        HashSigSigner.Signer[3] memory ss;
        HashSigExecutor.Key[3] memory ks;
        for (uint256 i; i < 3; ++i) {
            ss[i] = HashSigSigner.Signer(keccak256(abi.encode("secret", i)), keccak256(abi.encode("seed", i)), HEIGHT);
            ks[i] = ss[i].publicKey();
        }
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (ks[i].root > ks[j].root) {
                    (ks[i], ks[j]) = (ks[j], ks[i]);
                    (ss[i], ss[j]) = (ss[j], ss[i]);
                }
            }
        }
        for (uint256 i; i < 3; ++i) {
            signers[i] = ss[i];
            keys[i] = ks[i];
        }
    }

    // ───────── Helpers ─────────

    function _keyList() internal view returns (HashSigExecutor.Key[] memory list) {
        list = new HashSigExecutor.Key[](3);
        for (uint256 i; i < 3; ++i) {
            list[i] = keys[i];
        }
    }

    function _owners() internal view returns (address[] memory o) {
        o = new address[](2);
        (o[0], o[1]) = owner1 < owner2 ? (owner1, owner2) : (owner2, owner1);
    }

    /// @dev 2-of-2 ECDSA wallet with the module as executor, configured 2-of-3 PQ.
    function _deploy(uint32 pqDelay) internal returns (Multisig w) {
        return _deployWith(0, pqDelay);
    }

    /// @dev As _deploy, with the wallet's own timelock set to `walletDelay`.
    function _deployWith(uint32 walletDelay, uint32 pqDelay) internal returns (Multisig w) {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(HashSigExecutor.configure, (_keyList(), 2, pqDelay, new address[](0), uint16(0)));
        w = Multisig(
            payable(factory.createWithCalls(_owners(), walletDelay, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 10 ether);
    }

    /// @dev The lockdown batch: the module's own address becomes the sole owner
    /// at threshold 1, and each of `pending` (hashes in the wallet's own queue)
    /// is cancelled in the same transaction.
    function _lockdown(Multisig w, bytes32[] memory pending) internal view returns (bytes memory) {
        uint256 n = 4 + pending.length;
        address[] memory targets = new address[](n);
        uint256[] memory values = new uint256[](n);
        bytes[] memory datas = new bytes[](n);
        address[] memory o = _owners();
        datas[0] = abi.encodeCall(Multisig.addOwner, (address(pq)));
        datas[1] = abi.encodeCall(Multisig.setThreshold, (1));
        // Owner list after addOwner: SENTINEL -> pq -> o[0] -> o[1].
        datas[2] = abi.encodeCall(Multisig.removeOwner, (o[0], o[1]));
        datas[3] = abi.encodeCall(Multisig.removeOwner, (address(pq), o[0]));
        for (uint256 i; i < pending.length; ++i) {
            datas[4 + i] = abi.encodeCall(Multisig.cancelQueued, (pending[i]));
        }
        for (uint256 i; i < n; ++i) {
            targets[i] = address(w);
        }
        return abi.encodeCall(Multisig.batch, (targets, values, datas));
    }

    function _sigs(bytes32 digest, uint256 a, uint256 la, uint256 b, uint256 lb)
        internal
        view
        returns (HashSigExecutor.Sig[] memory s)
    {
        s = new HashSigExecutor.Sig[](2);
        s[0] = HashSigSigner.sign(signers[a], a, la, digest);
        s[1] = HashSigSigner.sign(signers[b], b, lb, digest);
    }

    function _execSigs(Multisig w, address to, uint256 value, bytes memory data, uint256 la, uint256 lb)
        internal
        view
        returns (HashSigExecutor.Sig[] memory)
    {
        (,, uint32 n,) = pq.configs(address(w));
        return _sigs(pq.getExecuteHash(address(w), to, value, data, n), 0, la, 1, lb);
    }

    function _ecdsa(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes memory) {
        bytes32 hash = w.getTransactionHash(to, value, data, w.nonce());
        (uint256 a, uint256 b) = owner1 < owner2 ? (pk1, pk2) : (pk2, pk1);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(a, hash);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(b, hash);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    // ───────── Signer self-consistency ─────────

    function test_signer_rootMatchesStoredKeys() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Key[] memory stored = pq.getKeys(address(w));
        assertEq(stored.length, 3);
        for (uint256 i; i < 3; ++i) {
            assertEq(stored[i].root, keys[i].root);
            assertEq(stored[i].seed, keys[i].seed);
            assertEq(stored[i].height, HEIGHT);
        }
        (uint16 t, uint32 d, uint32 n,) = pq.configs(address(w));
        assertEq(t, 2);
        assertEq(d, 0);
        assertEq(n, 0);
    }

    // ───────── Execute ─────────

    function test_execute_transfersEth() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1 ether, "", 0, 0);
        pq.execute(address(w), address(sink), 1 ether, "", s, "");
        assertEq(address(sink).balance, 1 ether);
        (,, uint32 n,) = pq.configs(address(w));
        assertEq(n, 1);
        assertTrue(pq.isLeafUsed(keys[0].root, 0));
        assertTrue(pq.isLeafUsed(keys[1].root, 0));
        assertFalse(pq.isLeafUsed(keys[2].root, 0));
    }

    function test_execute_anySubsetOfSigners() public {
        Multisig w = _deploy(0);
        (,, uint32 n,) = pq.configs(address(w));
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", n);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 0, 3, 2, 5), "");
        assertEq(address(sink).balance, 1);
    }

    function test_execute_emitsEvent() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(digest, 0, 0, 1, 0);
        vm.expectEmit(address(pq));
        emit HashSigExecutor.Executed(address(w), digest, 0);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_lastLeaf() public {
        Multisig w = _deploy(0);
        uint256 last = (1 << HEIGHT) - 1;
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", last, last), "");
        assertEq(address(sink).balance, 1);
    }

    function test_execute_revertLeafReused() public {
        Multisig w = _deploy(0);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        // An honest new message signed with an already-burned leaf.
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 2, "", 1, 0);
        vm.expectRevert(HashSigExecutor.LeafUsed.selector);
        pq.execute(address(w), address(sink), 2, "", s, "");
    }

    function test_execute_revertReplay() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        pq.execute(address(w), address(sink), 1, "", s, "");
        vm.expectRevert(HashSigExecutor.LeafUsed.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertWrongMessage() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 2, "", s, "");
    }

    function test_execute_revertOtherWallet() public {
        Multisig w1 = _deploy(0);
        Multisig w2 = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w1, address(sink), 1, "", 0, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w2), address(sink), 1, "", s, "");
    }

    function test_execute_revertTamperedChain() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].chain[17] = bytes32(uint256(s[1].chain[17]) ^ 1);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    /// @dev Hashing a chain forward raises its digit; the checksum must catch it.
    function test_execute_revertChainAdvanced() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        bytes32 root = keys[0].root;
        bytes32 md = keccak256(
            abi.encode(s[0].r, keys[0].seed, root, uint256(0), pq.getExecuteHash(address(w), address(sink), 1, "", 0))
        );
        uint256[67] memory d = HashSigSigner.digits(md);
        uint256 i;
        while (d[i] == 15) ++i;
        s[0].chain[i] = HashSigSigner.walk(keys[0].seed, 0, i, d[i], d[i] + 1, s[0].chain[i]);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertTamperedPath() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].path[2] = bytes32(0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertWrongLeafIndex() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].leaf = 1;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertLeafOutOfRange() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].leaf = 1 << HEIGHT;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertWrongPathLength() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        bytes32[] memory longer = new bytes32[](HEIGHT + 1);
        for (uint256 i; i < HEIGHT; ++i) {
            longer[i] = s[0].path[i];
        }
        s[0].path = longer;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertDuplicateSigner() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 0, 0, 0, 1), "");
    }

    function test_execute_revertDescendingSigners() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 1, 0, 0, 0), "");
    }

    function test_execute_revertKeyIndexOutOfRange() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].key = 3;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
    }

    function test_execute_revertTooFewSigs() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        HashSigExecutor.Sig[] memory one = new HashSigExecutor.Sig[](1);
        one[0] = s[0];
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", one, "");
    }

    function test_execute_revertUnconfigured() public {
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(0xBEEF), address(sink), 1, "", none, "");
    }

    /// @dev A rejected bundle leaves no trace: nothing is burned by a failure.
    function test_execute_failureBurnsNothing() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].chain[0] = 0;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertFalse(pq.isLeafUsed(keys[0].root, 0));
        assertFalse(pq.isLeafUsed(keys[1].root, 0));
    }

    function test_execute_innerRevertBubbles() public {
        Multisig w = _deploy(0);
        bytes memory data = abi.encodeCall(Multisig.setThreshold, (0));
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(w), 0, data, 0, 0);
        vm.expectRevert(Multisig.InvalidConfig.selector);
        pq.execute(address(w), address(w), 0, data, s, "");
    }

    function testFuzz_execute(uint96 value, bytes calldata data, uint8 la, uint8 lb) public {
        Multisig w = _deploy(0);
        uint256 amount = uint256(value) % 10 ether;
        la %= uint8(1 << HEIGHT);
        lb %= uint8(1 << HEIGHT);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), amount, data, la, lb);
        pq.execute(address(w), address(sink), amount, data, s, "");
        assertEq(address(sink).balance, amount);
    }

    // ───────── Delay ─────────

    function test_delay_queuesThenExecutes() public {
        Multisig w = _deploy(1 days);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertEq(address(sink).balance, 0);
        assertEq(pq.queued(address(w), hash), block.timestamp + 1 days);

        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, block.timestamp + 1 days));
        pq.executeQueued(address(w), address(sink), 1, "", 0);

        vm.warp(block.timestamp + 1 days);
        vm.prank(address(0xD00D)); // permissionless
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        assertEq(address(sink).balance, 1);
        assertEq(pq.queued(address(w), hash), 0);
    }

    function test_delay_revertExecuteQueuedTwice() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, 0));
        pq.executeQueued(address(w), address(sink), 1, "", 0);
    }

    function test_cancel_withSigs() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);

        HashSigExecutor.Sig[] memory c = _sigs(pq.getCancelHash(address(w), hash), 0, 1, 2, 0);
        vm.expectEmit(address(pq));
        emit HashSigExecutor.Cancelled(address(w), hash);
        pq.cancel(address(w), hash, c, "");
        assertEq(pq.queued(address(w), hash), 0);

        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, 0));
        pq.executeQueued(address(w), address(sink), 1, "", 0);
    }

    function test_cancel_byWalletItself() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory none;
        vm.prank(address(w));
        pq.cancel(address(w), hash, none, "");
        assertEq(pq.queued(address(w), hash), 0);
    }

    function test_cancel_revertWithoutSigs() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancel(address(w), hash, none, "");
    }

    /// @dev Execute signatures cannot be repurposed as a cancel, or vice versa.
    function test_cancel_revertExecuteDigest() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(hash, 0, 1, 1, 1);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancel(address(w), hash, s, "");
    }

    // ───────── Wallet-queue cancel ─────────

    /// @dev A drain queued in the wallet's own timelock by the ECDSA owners
    /// (or whoever holds their keys) is stopped immediately by threshold
    /// hash-based signatures — routing cancelQueued through execute would wait
    /// out at least the same delay and land too late.
    function test_cancelWallet_stopsEcdsaQueuedDrainInTime() public {
        Multisig w = _deployWith(1 days, 0);
        uint32 n0 = w.nonce();
        w.execute(address(sink), 5 ether, "", _ecdsa(w, address(sink), 5 ether, ""));
        bytes32 drain = w.getTransactionHash(address(sink), 5 ether, "", n0);
        assertGt(w.queued(drain), 0);

        vm.expectEmit(address(pq));
        emit HashSigExecutor.WalletCancelled(address(w), drain);
        pq.cancelWallet(address(w), drain, _sigs(pq.getCancelWalletHash(address(w), drain), 0, 0, 2, 0), "");
        assertEq(w.queued(drain), 0);

        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
        w.executeQueued(address(sink), 5 ether, "", n0);
        assertEq(address(sink).balance, 0);
    }

    function test_cancelWallet_revertNotQueued() public {
        Multisig w = _deployWith(1 days, 0);
        bytes32 h = keccak256("nothing");
        HashSigExecutor.Sig[] memory s = _sigs(pq.getCancelWalletHash(address(w), h), 0, 0, 1, 0);
        vm.expectRevert(HashSigExecutor.NotQueued.selector);
        pq.cancelWallet(address(w), h, s, "");
    }

    function test_cancelWallet_revertBadSigs() public {
        Multisig w = _deployWith(1 days, 0);
        uint32 n0 = w.nonce();
        w.execute(address(sink), 1, "", _ecdsa(w, address(sink), 1, ""));
        bytes32 drain = w.getTransactionHash(address(sink), 1, "", n0);
        // Signatures over the module-queue cancel digest are not wallet-cancel signatures.
        HashSigExecutor.Sig[] memory s = _sigs(pq.getCancelHash(address(w), drain), 0, 0, 1, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancelWallet(address(w), drain, s, "");
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancelWallet(address(w), drain, none, "");
    }

    function test_cancel_revertNotQueued() public {
        Multisig w = _deploy(1 days);
        bytes32 h = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(pq.getCancelHash(address(w), h), 0, 0, 1, 0);
        vm.expectRevert(HashSigExecutor.NotQueued.selector);
        pq.cancel(address(w), h, s, "");
    }

    /// @dev A cancel that arrives after execution fails loudly.
    function test_cancel_revertAfterExecuted() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 h = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(pq.getCancelHash(address(w), h), 1, 1, 2, 1);
        vm.expectRevert(HashSigExecutor.NotQueued.selector);
        pq.cancel(address(w), h, s, "");
    }

    // ───────── Configure ─────────

    function test_configure_revertThresholdZero() public {
        HashSigExecutor.Key[] memory k = _keyList();
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 0, 0, new address[](0), 0);
    }

    function test_configure_revertThresholdAboveKeys() public {
        HashSigExecutor.Key[] memory k = _keyList();
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 4, 0, new address[](0), 0);
    }

    function test_configure_revertUnsortedRoots() public {
        HashSigExecutor.Key[] memory k = _keyList();
        (k[0], k[1]) = (k[1], k[0]);
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, new address[](0), 0);
    }

    function test_configure_revertDuplicateRoot() public {
        HashSigExecutor.Key[] memory k = _keyList();
        k[1] = k[0];
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, new address[](0), 0);
    }

    function test_configure_keyCap() public {
        HashSigExecutor.Key[] memory k = new HashSigExecutor.Key[](33);
        for (uint256 i; i < 33; ++i) {
            k[i] = HashSigExecutor.Key(bytes32(0), bytes32(i + 1), 0);
        }
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 1, 0, new address[](0), 0);
        assembly ("memory-safe") {
            mstore(k, 32)
        }
        pq.configure(k, 32, 0, new address[](0), 0);
        assertEq(pq.getKeys(address(this)).length, 32);
    }

    function test_configure_revertHeightTooLarge() public {
        HashSigExecutor.Key[] memory k = _keyList();
        k[2].height = 33;
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, new address[](0), 0);
    }

    /// @dev Key rotation goes through the module itself and keeps the nonce.
    function test_configure_rotateThroughModule() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Key[] memory one = new HashSigExecutor.Key[](1);
        one[0] = keys[2];
        bytes memory data = abi.encodeCall(HashSigExecutor.configure, (one, 1, 0, new address[](0), uint16(0)));
        pq.execute(address(w), address(pq), 0, data, _execSigs(w, address(pq), 0, data, 0, 0), "");

        (uint16 t,, uint32 n,) = pq.configs(address(w));
        assertEq(t, 1);
        assertEq(n, 1);

        HashSigExecutor.Sig[] memory s = new HashSigExecutor.Sig[](1);
        s[0] = HashSigSigner.sign(signers[2], 0, 0, pq.getExecuteHash(address(w), address(sink), 1, "", 1));
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertEq(address(sink).balance, 1);
    }

    // ───────── Post-quantum lockdown ─────────

    /// @dev Rotating the ECDSA owner set to the module's own address — which has
    /// no private key — leaves hash-based signatures as the only way in. Every
    /// ECDSA route is checked: execute, onchain approval, and ERC-1271.
    function test_lockdown_ecdsaPathClosed() public {
        Multisig w = _deploy(0);
        bytes memory data = _lockdown(w, new bytes32[](0));
        pq.execute(address(w), address(w), 0, data, _execSigs(w, address(w), 0, data, 0, 0), "");

        address[] memory now_ = w.getOwners();
        assertEq(now_.length, 1);
        assertEq(now_[0], address(pq));
        assertEq(w.threshold(), 1);

        // execute: an old owner's ECDSA signature no longer counts.
        bytes32 hash = w.getTransactionHash(address(sink), 1, "", w.nonce());
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(pk1, hash);
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", abi.encodePacked(r, s_, v));

        // execute as sender (v = 0): an old owner is not an owner.
        vm.prank(owner1);
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", abi.encodePacked(bytes32(uint256(uint160(owner1))), bytes32(0), uint8(0)));

        // approve: refused outright.
        vm.prank(owner1);
        vm.expectRevert(Multisig.Unauthorized.selector);
        w.approve(hash, true);

        // ERC-1271: old owners cannot sign for the wallet.
        bytes32 msgHash = keccak256("order");
        bytes32 safe = keccak256(
            abi.encodePacked(
                "\x19\x01", w.DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256("SafeMessage(bytes32 hash)"), msgHash))
            )
        );
        (v, r, s_) = vm.sign(pk1, safe);
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.isValidSignature(msgHash, abi.encodePacked(r, s_, v));

        // Hash-based signatures still can.
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 1, 1), "");
        assertEq(address(sink).balance, 1);
    }

    /// @dev Positive control for the ERC-1271 check above: before lockdown the
    /// same digest construction, signed by both owners, is accepted.
    function test_lockdown_erc1271ControlBeforeLockdown() public {
        Multisig w = _deploy(0);
        bytes32 msgHash = keccak256("order");
        bytes32 safe = keccak256(
            abi.encodePacked(
                "\x19\x01", w.DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256("SafeMessage(bytes32 hash)"), msgHash))
            )
        );
        (uint256 a, uint256 b) = owner1 < owner2 ? (pk1, pk2) : (pk2, pk1);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(a, safe);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(b, safe);
        assertEq(w.isValidSignature(msgHash, abi.encodePacked(r1, s1, v1, r2, s2, v2)), bytes4(0x1626ba7e));
    }

    /// @dev Why the lockdown batch must cancel the wallet's own queue: a
    /// transaction the ECDSA owners queued BEFORE lockdown still executes after
    /// it, because executeQueued does not re-check signatures.
    function test_lockdown_pendingEcdsaQueueSurvivesUnlessCancelled() public {
        Multisig w = _deployWith(1 days, 0);
        uint32 n0 = w.nonce();
        w.execute(address(sink), 5, "", _ecdsa(w, address(sink), 5, ""));
        bytes32 pending = w.getTransactionHash(address(sink), 5, "", n0);
        assertGt(w.queued(pending), 0);

        bytes memory data = _lockdown(w, new bytes32[](0));
        pq.execute(address(w), address(w), 0, data, _execSigs(w, address(w), 0, data, 0, 0), "");
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(w), 0, data, 0);
        assertEq(w.getOwners()[0], address(pq));

        w.executeQueued(address(sink), 5, "", n0);
        assertEq(address(sink).balance, 5);
    }

    function test_lockdown_cancelsPendingEcdsaQueue() public {
        Multisig w = _deployWith(1 days, 0);
        uint32 n0 = w.nonce();
        w.execute(address(sink), 5, "", _ecdsa(w, address(sink), 5, ""));
        bytes32[] memory pending = new bytes32[](1);
        pending[0] = w.getTransactionHash(address(sink), 5, "", n0);

        bytes memory data = _lockdown(w, pending);
        pq.execute(address(w), address(w), 0, data, _execSigs(w, address(w), 0, data, 0, 0), "");
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(w), 0, data, 0);

        assertEq(w.queued(pending[0]), 0);
        vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
        w.executeQueued(address(sink), 5, "", n0);
    }

    // ───────── Fit with the wallet's timelock ─────────

    /// @dev The executor bypasses the wallet's timelock, so the module must not
    /// shorten it: a module configured with no delay still waits out the wallet's.
    function test_timelock_walletDelayApplies() public {
        Multisig w = _deployWith(2 days, 0);
        assertEq(pq.effectiveDelay(address(w)), 2 days);
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        assertEq(address(sink).balance, 0);
        assertEq(pq.queued(address(w), hash), block.timestamp + 2 days);

        vm.warp(block.timestamp + 2 days - 1);
        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, block.timestamp + 1));
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        vm.warp(block.timestamp + 1);
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        assertEq(address(sink).balance, 1);
    }

    function test_timelock_longerModuleDelayApplies() public {
        Multisig w = _deployWith(1 days, 3 days);
        assertEq(pq.effectiveDelay(address(w)), 3 days);
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        assertEq(pq.queued(address(w), hash), block.timestamp + 3 days);
    }

    /// @dev Raising the wallet's delay through the module takes effect for later
    /// actions, and the change itself waits out the delay in force when queued.
    function test_timelock_walletDelayChangeIsItselfTimelocked() public {
        Multisig w = _deployWith(1 days, 0);
        bytes memory data = abi.encodeCall(Multisig.setDelay, (5 days));
        pq.execute(address(w), address(w), 0, data, _execSigs(w, address(w), 0, data, 0, 0), "");
        assertEq(w.delay(), 1 days);
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(w), 0, data, 0);
        assertEq(w.delay(), 5 days);
        assertEq(pq.effectiveDelay(address(w)), 5 days);
    }

    /// @dev Cancel stays immediate whatever the delay.
    function test_timelock_cancelImmediateUnderWalletDelay() public {
        Multisig w = _deployWith(2 days, 0);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0), "");
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        pq.cancel(address(w), hash, _sigs(pq.getCancelHash(address(w), hash), 1, 1, 2, 1), "");
        assertEq(pq.queued(address(w), hash), 0);
    }

    // ───────── Hybrid mode ─────────

    uint256 constant E1 = 0xE1;
    uint256 constant E2 = 0xE2;
    uint256 constant E3 = 0xE3;

    function _ecdsaSet() internal pure returns (address[] memory a) {
        a = new address[](3);
        a[0] = vm.addr(E1);
        a[1] = vm.addr(E2);
        a[2] = vm.addr(E3);
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (a[i] > a[j]) (a[i], a[j]) = (a[j], a[i]);
            }
        }
    }

    /// @dev 2-of-3 hash-based AND 2-of-3 ECDSA (signer set held in the module).
    function _deployHybrid(uint32 walletDelay) internal returns (Multisig w) {
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(HashSigExecutor.configure, (_keyList(), 2, 0, _ecdsaSet(), uint16(2)));
        w = Multisig(
            payable(factory.createWithCalls(_owners(), walletDelay, 2, address(pq), nextSalt++, targets, values, datas))
        );
        vm.deal(address(w), 10 ether);
    }

    /// @dev ECDSA signatures over `digest` from the given keys, sorted by signer.
    function _ecdsaSigs(bytes32 digest, uint256 a, uint256 b) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.addr(a) < vm.addr(b) ? (a, b) : (b, a);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(x, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(y, digest);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    function _execDigest(Multisig w, address to, uint256 value, bytes memory data) internal view returns (bytes32) {
        (,, uint32 n,) = pq.configs(address(w));
        return pq.getExecuteHash(address(w), to, value, data, n);
    }

    function test_hybrid_configured() public {
        Multisig w = _deployHybrid(0);
        (,,, uint16 et) = pq.configs(address(w));
        assertEq(et, 2);
        assertEq(pq.getEcdsaSigners(address(w)).length, 3);
        assertTrue(pq.isEcdsaSigner(address(w), vm.addr(E1)));
        assertFalse(pq.isEcdsaSigner(address(w), owner1));
    }

    function test_hybrid_executeWithBoth() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _sigs(d, 0, 0, 1, 0), _ecdsaSigs(d, E1, E3));
        assertEq(address(sink).balance, 1);
    }

    /// @dev Hash-based signatures alone — a bug or break in the new code — are not enough.
    function test_hybrid_revertHashOnly() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
        assertFalse(pq.isLeafUsed(keys[0].root, 0), "a refused bundle burns nothing");
    }

    /// @dev ECDSA alone — a quantum break — is not enough either.
    function test_hybrid_revertEcdsaOnly() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory none;
        bytes memory e = _ecdsaSigs(d, E1, E2);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", none, e);
    }

    function test_hybrid_revertTooFewEcdsa() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(E1, d);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, abi.encodePacked(r, s_, v));
    }

    function test_hybrid_revertNonMemberEcdsa() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        // The wallet's own owners are not the module's ECDSA set.
        bytes memory e = _ecdsaSigs(d, pk1, E1);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, e);
    }

    function test_hybrid_revertUnsortedOrDuplicateEcdsa() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        bytes memory e = _ecdsaSigs(d, E1, E2);
        bytes memory swapped = bytes.concat(_slice(e, 65, 130), _slice(e, 0, 65));
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, swapped);
        bytes memory dup = bytes.concat(_slice(e, 0, 65), _slice(e, 0, 65));
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, dup);
    }

    function _slice(bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[from + i];
        }
    }

    /// @dev ECDSA signatures over the wallet's own Execute digest do not count.
    function test_hybrid_revertEcdsaOverWalletDigest() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        bytes memory e = _ecdsaSigs(w.getTransactionHash(address(sink), 1, "", w.nonce()), E1, E2);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, e);
    }

    /// @dev v = 0: the transaction sender counts as one ECDSA signer.
    function test_hybrid_senderCountsAsSigner() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        address a = vm.addr(E1);
        address b = vm.addr(E2);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(E2, d);
        bytes memory senderSlot = abi.encodePacked(bytes32(uint256(uint160(a))), bytes32(0), uint8(0));
        bytes memory signed = abi.encodePacked(r, s_, v);
        bytes memory e = a < b ? bytes.concat(senderSlot, signed) : bytes.concat(signed, senderSlot);
        vm.prank(a);
        pq.execute(address(w), address(sink), 1, "", s, e);
        assertEq(address(sink).balance, 1);
    }

    function test_hybrid_senderSlotRequiresSender() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        address a = vm.addr(E1);
        address b = vm.addr(E2);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(E2, d);
        bytes memory senderSlot = abi.encodePacked(bytes32(uint256(uint160(a))), bytes32(0), uint8(0));
        bytes memory signed = abi.encodePacked(r, s_, v);
        bytes memory e = a < b ? bytes.concat(senderSlot, signed) : bytes.concat(signed, senderSlot);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, e);
    }

    function test_hybrid_hashOnlyWalletRefusesEcdsaBytes() public {
        Multisig w = _deploy(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        bytes memory e = _ecdsaSigs(d, E1, E2);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, e);
    }

    function test_hybrid_cancelsNeedBoth() public {
        Multisig w = _deployHybrid(1 days);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _sigs(d, 0, 0, 1, 0), _ecdsaSigs(d, E1, E2));

        bytes32 c = pq.getCancelHash(address(w), d);
        HashSigExecutor.Sig[] memory cs = _sigs(c, 0, 1, 1, 1);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancel(address(w), d, cs, "");
        pq.cancel(address(w), d, cs, _ecdsaSigs(c, E2, E3));
        assertEq(pq.queued(address(w), d), 0);

        // Wallet queue: an ECDSA-owner drain needs both to cancel, too.
        uint32 n0 = w.nonce();
        w.execute(address(sink), 5, "", _ecdsa(w, address(sink), 5, ""));
        bytes32 drain = w.getTransactionHash(address(sink), 5, "", n0);
        bytes32 cw = pq.getCancelWalletHash(address(w), drain);
        HashSigExecutor.Sig[] memory ws = _sigs(cw, 0, 2, 2, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancelWallet(address(w), drain, ws, "");
        pq.cancelWallet(address(w), drain, ws, _ecdsaSigs(cw, E1, E3));
        assertEq(w.queued(drain), 0);
    }

    function test_hybrid_configureValidation() public {
        HashSigExecutor.Key[] memory k = _keyList();
        address[] memory e = _ecdsaSet();
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, e, 4); // threshold above signers
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, e, 0); // signers without a threshold
        address[] memory unsorted = new address[](2);
        (unsorted[0], unsorted[1]) = (e[1], e[0]);
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, unsorted, 1);
        address[] memory zero = new address[](1);
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, zero, 1);
        address[] memory many = new address[](33);
        for (uint256 i; i < 33; ++i) {
            many[i] = address(uint160(i + 1));
        }
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0, many, 1);
    }

    /// @dev Reconfiguring replaces the ECDSA set: old signers stop counting,
    /// and leaving hybrid mode is itself a hybrid-authorised action.
    function test_hybrid_rotateSignerSetAndLeave() public {
        Multisig w = _deployHybrid(0);
        address[] memory one = new address[](1);
        one[0] = vm.addr(0xE4);
        bytes memory data = abi.encodeCall(HashSigExecutor.configure, (_keyList(), 2, 0, one, uint16(1)));
        bytes32 d = _execDigest(w, address(pq), 0, data);
        pq.execute(address(w), address(pq), 0, data, _sigs(d, 0, 0, 1, 0), _ecdsaSigs(d, E1, E2));
        assertFalse(pq.isEcdsaSigner(address(w), vm.addr(E1)));
        assertTrue(pq.isEcdsaSigner(address(w), one[0]));

        bytes memory leave = abi.encodeCall(HashSigExecutor.configure, (_keyList(), 2, 0, new address[](0), uint16(0)));
        d = _execDigest(w, address(pq), 0, leave);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(0xE4, d);
        pq.execute(address(w), address(pq), 0, leave, _sigs(d, 0, 1, 1, 1), abi.encodePacked(r, s_, v));
        (,,, uint16 et) = pq.configs(address(w));
        assertEq(et, 0);
        assertFalse(pq.isEcdsaSigner(address(w), one[0]));

        d = _execDigest(w, address(sink), 1, "");
        pq.execute(address(w), address(sink), 1, "", _sigs(d, 0, 2, 1, 2), "");
        assertEq(address(sink).balance, 1);
    }

    /// @dev The full transition posture: wallet locked down, module in hybrid
    /// mode. The wallet's ECDSA owners cannot act alone, and neither scheme
    /// alone can move funds.
    function test_hybrid_withLockdown() public {
        Multisig w = _deployHybrid(0);
        bytes memory data = _lockdown(w, new bytes32[](0));
        bytes32 d = _execDigest(w, address(w), 0, data);
        pq.execute(address(w), address(w), 0, data, _sigs(d, 0, 0, 1, 0), _ecdsaSigs(d, E1, E2));
        assertEq(w.getOwners()[0], address(pq));

        bytes32 walletHash = w.getTransactionHash(address(sink), 1, "", w.nonce());
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(pk1, walletHash);
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", abi.encodePacked(r, s_, v));

        d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 1, 1, 1);
        bytes memory e = _ecdsaSigs(d, E1, E2);
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s, "");
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", none, e);
        pq.execute(address(w), address(sink), 1, "", s, e);
        assertEq(address(sink).balance, 1);
    }

    function test_gas_hybridTwoOfThree() public {
        Multisig w = _deployHybrid(0);
        bytes32 d = _execDigest(w, address(sink), 1, "");
        HashSigExecutor.Sig[] memory s = _sigs(d, 0, 0, 1, 0);
        bytes memory e = _ecdsaSigs(d, E1, E2);
        uint256 g = gasleft();
        pq.execute(address(w), address(sink), 1, "", s, e);
        g -= gasleft();
        emit log_named_uint("hybrid execute 2-of-3 + 2 ECDSA (excl. calldata)", g);
    }

    // ───────── Gas ─────────

    function test_gas_twoOfThree() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        uint256 g = gasleft();
        pq.execute(address(w), address(sink), 1, "", s, "");
        g -= gasleft();
        emit log_named_uint("execute 2-of-3, height 3 (excl. calldata)", g);
        emit log_named_uint("calldata bytes per signature", abi.encode(s[0]).length);
    }
}

/// @dev Exposes the assembly verifier's internals.
contract HashSigInternals is HashSigExecutor {
    function wotsLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[67] calldata chain)
        external
        pure
        returns (bytes32)
    {
        return _wotsLeaf(seed, leaf, md, chain);
    }

    function merkleRoot(bytes32 seed, uint256 index, bytes32 node, bytes32[] calldata path)
        external
        pure
        returns (bytes32)
    {
        return _merkleRoot(seed, index, node, path);
    }
}

/// @dev Differential fuzzing: the assembly against a plain-Solidity rendering
/// of the spec in the contract header, on arbitrary inputs — not only valid
/// signatures, so a divergence on malformed input cannot hide.
contract HashSigDifferentialTest is Test {
    HashSigInternals internals;

    function setUp() public {
        internals = new HashSigInternals();
    }

    function _refLeaf(bytes32 seed, uint256 leaf, bytes32 md, bytes32[67] memory chain)
        internal
        pure
        returns (bytes32)
    {
        uint256[67] memory d = HashSigSigner.digits(md);
        bytes32[67] memory ends;
        for (uint256 i; i < 67; ++i) {
            ends[i] = HashSigSigner.walk(seed, leaf, i, d[i], 15, chain[i]);
        }
        return keccak256(abi.encodePacked(seed, bytes32((uint256(1) << 248) | (leaf << 64)), ends));
    }

    function _refRoot(bytes32 seed, uint256 index, bytes32 node, bytes32[] memory path)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 l; l < path.length; ++l) {
            uint256 parent = index >> 1;
            node = index & 1 == 0
                ? HashSigSigner.node(seed, l + 1, parent, node, path[l])
                : HashSigSigner.node(seed, l + 1, parent, path[l], node);
            index = parent;
        }
        return node;
    }

    function testFuzz_wotsLeafMatchesReference(bytes32 seed, uint32 leaf, bytes32 md, bytes32[67] calldata chain)
        public
        view
    {
        assertEq(internals.wotsLeaf(seed, leaf, md, chain), _refLeaf(seed, leaf, md, chain));
    }

    /// @dev Extreme digests: all-zero digits walk every chain the full 15 steps
    /// with the maximum checksum; all-15 digits walk none but the checksum chains.
    function test_wotsLeafExtremeDigests() public view {
        bytes32[67] memory chain;
        for (uint256 i; i < 67; ++i) {
            chain[i] = keccak256(abi.encode(i));
        }
        bytes32[3] memory mds = [bytes32(0), bytes32(type(uint256).max), bytes32(uint256(0xF0F0) << 240)];
        for (uint256 k; k < 3; ++k) {
            assertEq(internals.wotsLeaf(bytes32("s"), 7, mds[k], chain), _refLeaf(bytes32("s"), 7, mds[k], chain));
        }
    }

    function testFuzz_merkleRootMatchesReference(bytes32 seed, uint256 index, bytes32 node, bytes32[] memory path)
        public
        view
    {
        if (path.length > 32) {
            assembly ("memory-safe") {
                mstore(path, 32)
            }
        }
        index = path.length == 0 ? 0 : index % (1 << path.length);
        assertEq(internals.merkleRoot(seed, index, node, path), _refRoot(seed, index, node, path));
    }

    function test_merkleRootMaxHeight() public view {
        bytes32[] memory path = new bytes32[](32);
        for (uint256 i; i < 32; ++i) {
            path[i] = keccak256(abi.encode("p", i));
        }
        uint256 last = (uint256(1) << 32) - 1;
        assertEq(
            internals.merkleRoot(bytes32("s"), last, bytes32("n"), path),
            _refRoot(bytes32("s"), last, bytes32("n"), path)
        );
    }
}
