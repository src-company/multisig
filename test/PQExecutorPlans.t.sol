// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "forge-std/Test.sol";
import {Multisig, MultisigFactory} from "../src/Multisig.sol";
import {PQExecutor} from "../src/mods/PQExecutor.sol";
import {HashSigExecutor} from "../src/mods/HashSigExecutor.sol";
import {WotsXmssVerifier} from "../src/mods/verifiers/WotsXmssVerifier.sol";
import {HashSigSigner} from "./HashSigExecutor.t.sol";

contract PlanSink {
    fallback() external payable {}
}

/// @dev The safe-default plans built by dapp/pqexecutor.js: the calldata must
/// match a Solidity rebuild byte for byte (test/fixtures/pqexec-plans.json),
/// and the plans must actually produce the intended posture on a real wallet.
contract PQExecutorPlansTest is Test {
    using HashSigSigner for HashSigSigner.Signer;

    // ───────── Same calldata as the JS client ─────────

    function _upgradeData(
        address wallet,
        address executor,
        PQExecutor.KeyInput[] memory sortedKeys,
        uint16 threshold,
        address[] memory ecdsaSorted,
        uint16 ecdsaThreshold,
        bytes32[] memory pending
    ) internal pure returns (bytes memory) {
        uint256 n = 3 + pending.length;
        address[] memory targets = new address[](n);
        uint256[] memory values = new uint256[](n);
        bytes[] memory datas = new bytes[](n);
        targets[0] = executor;
        datas[0] = abi.encodeCall(PQExecutor.configure, (sortedKeys, threshold, ecdsaSorted, ecdsaThreshold));
        targets[1] = wallet;
        datas[1] = abi.encodeCall(Multisig.setExecutor, (executor));
        targets[2] = executor;
        datas[2] = abi.encodeCall(PQExecutor.lockSelf, ());
        for (uint256 i; i < pending.length; ++i) {
            targets[3 + i] = wallet;
            datas[3 + i] = abi.encodeCall(Multisig.cancelQueued, (pending[i]));
        }
        return abi.encodeCall(Multisig.batch, (targets, values, datas));
    }

    string json;

    function _fixtureKeys() internal view returns (PQExecutor.KeyInput[] memory keys) {
        keys = new PQExecutor.KeyInput[](2);
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".scenario.keys[", vm.toString(i), "]");
            keys[i] = PQExecutor.KeyInput(
                vm.parseJsonAddress(json, string.concat(p, ".verifier")),
                vm.parseJsonBytes(json, string.concat(p, ".publicKey"))
            );
        }
        if (
            keccak256(abi.encode(keys[0].verifier, keys[0].publicKey))
                > keccak256(abi.encode(keys[1].verifier, keys[1].publicKey))
        ) {
            (keys[0], keys[1]) = (keys[1], keys[0]);
        }
    }

    function _fixtureEcdsa() internal view returns (address[] memory ecdsa) {
        address[] memory owners = vm.parseJsonAddressArray(json, ".scenario.owners");
        ecdsa = new address[](2);
        (ecdsa[0], ecdsa[1]) = owners[0] < owners[1] ? (owners[0], owners[1]) : (owners[1], owners[0]);
    }

    function test_plans_keyOrderMatchesJsClient() public {
        json = vm.readFile("test/fixtures/pqexec-plans.json");
        PQExecutor.KeyInput[] memory keys = _fixtureKeys();
        bytes32[] memory ids = vm.parseJsonBytes32Array(json, ".sortedKeyIds");
        assertEq(ids[0], keccak256(abi.encode(keys[0].verifier, keys[0].publicKey)));
        assertEq(ids[1], keccak256(abi.encode(keys[1].verifier, keys[1].publicKey)));
    }

    function test_plans_upgradeMatchesJsClient() public {
        json = vm.readFile("test/fixtures/pqexec-plans.json");
        bytes memory upgrade = _upgradeData(
            vm.parseJsonAddress(json, ".scenario.wallet"),
            vm.parseJsonAddress(json, ".scenario.executor"),
            _fixtureKeys(),
            2,
            _fixtureEcdsa(),
            2,
            vm.parseJsonBytes32Array(json, ".scenario.pending")
        );
        assertEq(keccak256(upgrade), keccak256(vm.parseJsonBytes(json, ".upgrade")));
    }

    function test_plans_newWalletMatchesJsClient() public {
        json = vm.readFile("test/fixtures/pqexec-plans.json");
        address executor = vm.parseJsonAddress(json, ".scenario.executor");
        address[] memory one = new address[](1);
        one[0] = executor;
        bytes[] memory datas = new bytes[](1);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_fixtureKeys(), 2, _fixtureEcdsa(), uint16(2)));
        bytes memory created = abi.encodeCall(
            MultisigFactory.createWithCalls,
            (
                one,
                uint32(vm.parseJsonUint(json, ".scenario.walletDelay")),
                1,
                executor,
                vm.parseJsonUint(json, ".scenario.salt"),
                one,
                new uint256[](1),
                datas
            )
        );
        assertEq(keccak256(created), keccak256(vm.parseJsonBytes(json, ".newWallet")));
    }

    function test_plans_digestsMatchJsClient() public {
        json = vm.readFile("test/fixtures/pqexec-plans.json");
        address executor = vm.parseJsonAddress(json, ".scenario.executor");
        address wallet = vm.parseJsonAddress(json, ".scenario.wallet");
        vm.etch(executor, address(new PQExecutor()).code);
        vm.chainId(31337);
        PQExecutor x = PQExecutor(executor);
        bytes32 d = x.getExecuteHash(wallet, address(0xdead), 1, hex"1234", 3, 2, 1900000000);
        assertEq(d, vm.parseJsonBytes32(json, ".executeDigest"), "execute");
        bytes32[] memory pending = vm.parseJsonBytes32Array(json, ".scenario.pending");
        bytes32[] memory both = new bytes32[](pending.length + 1);
        for (uint256 i; i < pending.length; ++i) {
            both[i] = pending[i];
        }
        both[pending.length] = d;
        assertEq(x.getCancelHash(wallet, both, 2), vm.parseJsonBytes32(json, ".cancelDigest"), "cancel");
        assertEq(
            x.getCancelWalletHash(wallet, pending, 2), vm.parseJsonBytes32(json, ".cancelWalletDigest"), "cancelWallet"
        );
        assertEq(x.getLockHash(wallet, 3, 2), vm.parseJsonBytes32(json, ".lockDigest"), "lock");
    }

    // ───────── The plans work on real wallets ─────────

    MultisigFactory factory;
    PQExecutor pq;
    WotsXmssVerifier wots;
    PlanSink sink;
    uint256 pk1 = 0xA1;
    uint256 pk2 = 0xB2;
    HashSigSigner.Signer[2] signers;
    PQExecutor.KeyInput[2] inputs;

    function setUp() public {
        factory = new MultisigFactory();
        pq = new PQExecutor();
        wots = new WotsXmssVerifier();
        sink = new PlanSink();
        HashSigSigner.Signer[2] memory ss;
        PQExecutor.KeyInput[2] memory ks;
        for (uint256 i; i < 2; ++i) {
            ss[i] = HashSigSigner.Signer(keccak256(abi.encode("plan s", i)), keccak256(abi.encode("plan seed", i)), 3);
            HashSigExecutor.Key memory k = ss[i].publicKey();
            ks[i] = PQExecutor.KeyInput(address(wots), abi.encode(k.seed, k.root, k.height));
        }
        if (
            keccak256(abi.encode(ks[0].verifier, ks[0].publicKey))
                > keccak256(abi.encode(ks[1].verifier, ks[1].publicKey))
        ) {
            (ss[0], ss[1]) = (ss[1], ss[0]);
            (ks[0], ks[1]) = (ks[1], ks[0]);
        }
        signers[0] = ss[0];
        signers[1] = ss[1];
        inputs[0] = ks[0];
        inputs[1] = ks[1];
    }

    function _keys() internal view returns (PQExecutor.KeyInput[] memory k) {
        k = new PQExecutor.KeyInput[](2);
        k[0] = inputs[0];
        k[1] = inputs[1];
    }

    function _owners() internal view returns (address[] memory o) {
        o = new address[](2);
        (o[0], o[1]) = vm.addr(pk1) < vm.addr(pk2) ? (vm.addr(pk1), vm.addr(pk2)) : (vm.addr(pk2), vm.addr(pk1));
    }

    function _ownerSigs(bytes32 digest) internal view returns (bytes memory) {
        (uint256 a, uint256 b) = vm.addr(pk1) < vm.addr(pk2) ? (pk1, pk2) : (pk2, pk1);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(a, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(b, digest);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    function _pqSigs(bytes32 d, uint256 leaf) internal view returns (PQExecutor.Sig[] memory s) {
        s = new PQExecutor.Sig[](2);
        for (uint256 i; i < 2; ++i) {
            HashSigExecutor.Sig memory w = HashSigSigner.sign(signers[i], i, leaf, d);
            s[i] = PQExecutor.Sig(i, abi.encode(w.leaf, w.r, w.chain, w.path));
        }
    }

    /// @dev Both halves move funds; either alone does not; the old ECDSA path
    /// through the wallet is closed.
    function _assertSafePosture(Multisig w, uint256 leaf) internal {
        _assertLocked(w);
        (, uint32 n, uint32 ep,) = pq.configs(address(w));
        bytes32 d = pq.getExecuteHash(address(w), address(sink), 1, "", n, ep, type(uint48).max);
        PQExecutor.Sig[] memory s = _pqSigs(d, leaf);
        bytes memory e = _ownerSigs(d);
        _assertHalvesRefused(w, s, e);
        _assertBothMove(w, s, e, n, ep);
    }

    function _assertLocked(Multisig w) internal {
        assertEq(w.executor(), address(pq));
        address[] memory o = w.getOwners();
        assertEq(o.length, 1);
        assertEq(o[0], address(pq));
        assertEq(w.threshold(), 1);
        (uint16 t,,, uint16 et) = pq.configs(address(w));
        assertEq(t, 2);
        assertEq(et, 2);
        bytes memory walletSigs = _ownerSigs(w.getTransactionHash(address(sink), 1, "", w.nonce()));
        vm.expectRevert(Multisig.InvalidSig.selector);
        w.execute(address(sink), 1, "", walletSigs);
    }

    function _assertHalvesRefused(Multisig w, PQExecutor.Sig[] memory s, bytes memory e) internal {
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", type(uint48).max, s, "");
        vm.expectRevert(PQExecutor.InvalidSig.selector);
        pq.execute(address(w), address(sink), 1, "", type(uint48).max, new PQExecutor.Sig[](0), e);
    }

    function _assertBothMove(Multisig w, PQExecutor.Sig[] memory s, bytes memory e, uint32 n, uint32 ep) internal {
        uint256 before = address(sink).balance;
        uint256 delay = pq.effectiveDelay(address(w));
        pq.execute(address(w), address(sink), 1, "", type(uint48).max, s, e);
        if (delay != 0) {
            vm.warp(block.timestamp + delay);
            pq.executeQueued(address(w), address(sink), 1, "", n, ep, type(uint48).max);
        }
        assertEq(address(sink).balance, before + 1);
    }

    /// @dev An existing timelocked wallet, with a drain already queued by its
    /// ECDSA owners, takes the upgrade batch through its normal flow. The
    /// drain is cancelled in the same batch, and the posture is safe.
    function test_plans_upgradeEndToEnd() public {
        Multisig w = Multisig(payable(factory.create(_owners(), 1 days, 2, address(0), 1)));
        vm.deal(address(w), 10 ether);

        uint32 nd = w.nonce();
        w.execute(address(sink), 5 ether, "", _ownerSigs(w.getTransactionHash(address(sink), 5 ether, "", nd)));
        bytes32[] memory pending = new bytes32[](1);
        pending[0] = w.getTransactionHash(address(sink), 5 ether, "", nd);

        bytes memory plan = _upgradeData(address(w), address(pq), _keys(), 2, _owners(), 2, pending);
        uint32 nu = w.nonce();
        w.execute(address(w), 0, plan, _ownerSigs(w.getTransactionHash(address(w), 0, plan, nu)));
        vm.warp(block.timestamp + 1 days);
        w.executeQueued(address(w), 0, plan, nu);

        vm.expectRevert(abi.encodeWithSelector(Multisig.NotReady.selector, 0));
        w.executeQueued(address(sink), 5 ether, "", nd);
        _assertSafePosture(w, 0);
    }

    /// @dev Review F-2: the plan no longer lists owners to remove, so a
    /// proposal cannot leave one behind — a 3-owner wallet whose proposer
    /// hoped to stay ends with the module as sole owner.
    function test_plans_upgradeRemovesEveryLiveOwner() public {
        address[] memory three = new address[](3);
        three[0] = vm.addr(pk1);
        three[1] = vm.addr(pk2);
        three[2] = vm.addr(0xC3);
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (three[i] > three[j]) (three[i], three[j]) = (three[j], three[i]);
            }
        }
        Multisig w = Multisig(payable(factory.create(three, 0, 2, address(0), 9)));
        bytes memory plan = _upgradeData(address(w), address(pq), _keys(), 2, _owners(), 2, new bytes32[](0));
        w.execute(address(w), 0, plan, _ownerSigs(w.getTransactionHash(address(w), 0, plan, w.nonce())));
        address[] memory o = w.getOwners();
        assertEq(o.length, 1);
        assertEq(o[0], address(pq));
        assertEq(w.threshold(), 1);
    }

    /// @dev A wallet born in the safe posture.
    function test_plans_newWalletEndToEnd() public {
        address[] memory one = new address[](1);
        one[0] = address(pq);
        uint256[] memory zero = new uint256[](1);
        bytes[] memory datas = new bytes[](1);
        datas[0] = abi.encodeCall(PQExecutor.configure, (_keys(), 2, _owners(), uint16(2)));
        Multisig w = Multisig(payable(factory.createWithCalls(one, 0, 1, address(pq), 2, one, zero, datas)));
        vm.deal(address(w), 1 ether);
        _assertSafePosture(w, 0);
    }
}
