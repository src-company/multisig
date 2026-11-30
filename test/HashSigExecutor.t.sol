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

    function secretKey(Signer memory k, uint256 leaf, uint256 i) internal pure returns (bytes32) {
        return h3(k.secret, bytes32(leaf), bytes32(i));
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
        s.r = h3(k.secret, bytes32(leaf), digest); // deterministic randomiser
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
        address[] memory targets = new address[](1);
        uint256[] memory values = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        targets[0] = address(pq);
        datas[0] = abi.encodeCall(HashSigExecutor.configure, (_keyList(), 2, pqDelay));
        w = Multisig(payable(factory.createWithCalls(_owners(), 0, 2, address(pq), nextSalt++, targets, values, datas)));
        vm.deal(address(w), 10 ether);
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
        (,, uint32 n) = pq.configs(address(w));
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
        (uint16 t, uint32 d, uint32 n) = pq.configs(address(w));
        assertEq(t, 2);
        assertEq(d, 0);
        assertEq(n, 0);
    }

    // ───────── Execute ─────────

    function test_execute_transfersEth() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1 ether, "", 0, 0);
        pq.execute(address(w), address(sink), 1 ether, "", s);
        assertEq(address(sink).balance, 1 ether);
        (,, uint32 n) = pq.configs(address(w));
        assertEq(n, 1);
        assertTrue(pq.isLeafUsed(keys[0].root, 0));
        assertTrue(pq.isLeafUsed(keys[1].root, 0));
        assertFalse(pq.isLeafUsed(keys[2].root, 0));
    }

    function test_execute_anySubsetOfSigners() public {
        Multisig w = _deploy(0);
        (,, uint32 n) = pq.configs(address(w));
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", n);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 0, 3, 2, 5));
        assertEq(address(sink).balance, 1);
    }

    function test_execute_emitsEvent() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(digest, 0, 0, 1, 0);
        vm.expectEmit(address(pq));
        emit HashSigExecutor.Executed(address(w), digest, 0);
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_lastLeaf() public {
        Multisig w = _deploy(0);
        uint256 last = (1 << HEIGHT) - 1;
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", last, last));
        assertEq(address(sink).balance, 1);
    }

    function test_execute_revertLeafReused() public {
        Multisig w = _deploy(0);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0));
        // An honest new message signed with an already-burned leaf.
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 2, "", 1, 0);
        vm.expectRevert(HashSigExecutor.LeafUsed.selector);
        pq.execute(address(w), address(sink), 2, "", s);
    }

    function test_execute_revertReplay() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        pq.execute(address(w), address(sink), 1, "", s);
        vm.expectRevert(HashSigExecutor.LeafUsed.selector);
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertWrongMessage() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 2, "", s);
    }

    function test_execute_revertOtherWallet() public {
        Multisig w1 = _deploy(0);
        Multisig w2 = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w1, address(sink), 1, "", 0, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w2), address(sink), 1, "", s);
    }

    function test_execute_revertTamperedChain() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].chain[17] = bytes32(uint256(s[1].chain[17]) ^ 1);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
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
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertTamperedPath() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].path[2] = bytes32(0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertWrongLeafIndex() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].leaf = 1;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertLeafOutOfRange() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[0].leaf = 1 << HEIGHT;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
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
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertDuplicateSigner() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 0, 0, 0, 1));
    }

    function test_execute_revertDescendingSigners() public {
        Multisig w = _deploy(0);
        bytes32 digest = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", _sigs(digest, 1, 0, 0, 0));
    }

    function test_execute_revertKeyIndexOutOfRange() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].key = 3;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
    }

    function test_execute_revertTooFewSigs() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        HashSigExecutor.Sig[] memory one = new HashSigExecutor.Sig[](1);
        one[0] = s[0];
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", one);
    }

    function test_execute_revertUnconfigured() public {
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(0xBEEF), address(sink), 1, "", none);
    }

    /// @dev A rejected bundle leaves no trace: nothing is burned by a failure.
    function test_execute_failureBurnsNothing() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        s[1].chain[0] = 0;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", s);
        assertFalse(pq.isLeafUsed(keys[0].root, 0));
        assertFalse(pq.isLeafUsed(keys[1].root, 0));
    }

    function test_execute_innerRevertBubbles() public {
        Multisig w = _deploy(0);
        bytes memory data = abi.encodeCall(Multisig.setThreshold, (0));
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(w), 0, data, 0, 0);
        vm.expectRevert(Multisig.InvalidConfig.selector);
        pq.execute(address(w), address(w), 0, data, s);
    }

    function testFuzz_execute(uint96 value, bytes calldata data, uint8 la, uint8 lb) public {
        Multisig w = _deploy(0);
        uint256 amount = uint256(value) % 10 ether;
        la %= uint8(1 << HEIGHT);
        lb %= uint8(1 << HEIGHT);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), amount, data, la, lb);
        pq.execute(address(w), address(sink), amount, data, s);
        assertEq(address(sink).balance, amount);
    }

    // ───────── Delay ─────────

    function test_delay_queuesThenExecutes() public {
        Multisig w = _deploy(1 days);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        pq.execute(address(w), address(sink), 1, "", s);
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
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0));
        vm.warp(block.timestamp + 1 days);
        pq.executeQueued(address(w), address(sink), 1, "", 0);
        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, 0));
        pq.executeQueued(address(w), address(sink), 1, "", 0);
    }

    function test_cancel_withSigs() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0));
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);

        HashSigExecutor.Sig[] memory c = _sigs(pq.getCancelHash(address(w), hash), 0, 1, 2, 0);
        vm.expectEmit(address(pq));
        emit HashSigExecutor.Cancelled(address(w), hash);
        pq.cancel(address(w), hash, c);
        assertEq(pq.queued(address(w), hash), 0);

        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(HashSigExecutor.NotReady.selector, 0));
        pq.executeQueued(address(w), address(sink), 1, "", 0);
    }

    function test_cancel_byWalletItself() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0));
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory none;
        vm.prank(address(w));
        pq.cancel(address(w), hash, none);
        assertEq(pq.queued(address(w), hash), 0);
    }

    function test_cancel_revertWithoutSigs() public {
        Multisig w = _deploy(1 days);
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 0, 0));
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory none;
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancel(address(w), hash, none);
    }

    /// @dev Execute signatures cannot be repurposed as a cancel, or vice versa.
    function test_cancel_revertExecuteDigest() public {
        Multisig w = _deploy(1 days);
        bytes32 hash = pq.getExecuteHash(address(w), address(sink), 1, "", 0);
        HashSigExecutor.Sig[] memory s = _sigs(hash, 0, 0, 1, 0);
        vm.expectRevert(HashSigExecutor.InvalidSig.selector);
        pq.cancel(address(w), hash, s);
    }

    // ───────── Configure ─────────

    function test_configure_revertThresholdZero() public {
        HashSigExecutor.Key[] memory k = _keyList();
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 0, 0);
    }

    function test_configure_revertThresholdAboveKeys() public {
        HashSigExecutor.Key[] memory k = _keyList();
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 4, 0);
    }

    function test_configure_revertUnsortedRoots() public {
        HashSigExecutor.Key[] memory k = _keyList();
        (k[0], k[1]) = (k[1], k[0]);
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0);
    }

    function test_configure_revertDuplicateRoot() public {
        HashSigExecutor.Key[] memory k = _keyList();
        k[1] = k[0];
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0);
    }

    function test_configure_revertHeightTooLarge() public {
        HashSigExecutor.Key[] memory k = _keyList();
        k[2].height = 33;
        vm.expectRevert(HashSigExecutor.InvalidConfig.selector);
        pq.configure(k, 2, 0);
    }

    /// @dev Key rotation goes through the module itself and keeps the nonce.
    function test_configure_rotateThroughModule() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Key[] memory one = new HashSigExecutor.Key[](1);
        one[0] = keys[2];
        bytes memory data = abi.encodeCall(HashSigExecutor.configure, (one, 1, 0));
        pq.execute(address(w), address(pq), 0, data, _execSigs(w, address(pq), 0, data, 0, 0));

        (uint16 t,, uint32 n) = pq.configs(address(w));
        assertEq(t, 1);
        assertEq(n, 1);

        HashSigExecutor.Sig[] memory s = new HashSigExecutor.Sig[](1);
        s[0] = HashSigSigner.sign(signers[2], 0, 0, pq.getExecuteHash(address(w), address(sink), 1, "", 1));
        pq.execute(address(w), address(sink), 1, "", s);
        assertEq(address(sink).balance, 1);
    }

    // ───────── Post-quantum lockdown ─────────

    /// @dev Rotating the ECDSA owner set to the module's own address — which has
    /// no private key — leaves hash-based signatures as the only way in.
    function test_lockdown_ecdsaPathClosed() public {
        Multisig w = _deploy(0);
        bytes memory lock = abi.encodeCall(Multisig.addOwner, (address(pq)));
        address[] memory targets = new address[](4);
        uint256[] memory values = new uint256[](4);
        bytes[] memory datas = new bytes[](4);
        targets[0] = address(w);
        targets[1] = address(w);
        targets[2] = address(w);
        targets[3] = address(w);
        datas[0] = lock;
        datas[1] = abi.encodeCall(Multisig.setThreshold, (1));
        // Owner list after addOwner: SENTINEL -> pq -> first -> second.
        address[] memory o = _owners();
        datas[2] = abi.encodeCall(Multisig.removeOwner, (o[0], o[1]));
        datas[3] = abi.encodeCall(Multisig.removeOwner, (address(pq), o[0]));
        bytes memory data = abi.encodeCall(Multisig.batch, (targets, values, datas));
        pq.execute(address(w), address(w), 0, data, _execSigs(w, address(w), 0, data, 0, 0));

        address[] memory now_ = w.getOwners();
        assertEq(now_.length, 1);
        assertEq(now_[0], address(pq));
        assertEq(w.threshold(), 1);

        // The old ECDSA owners can no longer act.
        bytes memory sig = _ecdsa(w, address(sink), 1, "");
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", sig);

        // Hash-based signatures still can.
        pq.execute(address(w), address(sink), 1, "", _execSigs(w, address(sink), 1, "", 1, 1));
        assertEq(address(sink).balance, 1);
    }

    // ───────── Gas ─────────

    function test_gas_twoOfThree() public {
        Multisig w = _deploy(0);
        HashSigExecutor.Sig[] memory s = _execSigs(w, address(sink), 1, "", 0, 0);
        uint256 g = gasleft();
        pq.execute(address(w), address(sink), 1, "", s);
        g -= gasleft();
        emit log_named_uint("execute 2-of-3, height 3 (excl. calldata)", g);
        emit log_named_uint("calldata bytes per signature", abi.encode(s[0]).length);
    }
}
