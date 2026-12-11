"""Offline tests of the shared core: keystore counters, signature sizes, trees, sighash signing."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import shrincstx  # noqa: E402,F401  (puts the vendored test_framework on sys.path)
from shrincstx import keystore as ks_mod  # noqa: E402
from shrincstx import p2mr  # noqa: E402
from shrincstx.keystore import Keystore, KeystoreError  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from test_framework.script import OP_CHECKSIG, CScript  # noqa: E402

FAKE_TXID = "11" * 32


class TmpKeystore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.ks = Keystore(os.path.join(self.dir.name, "ks.json"))

    def tearDown(self):
        self.dir.cleanup()


def single_key_tree(pk, csv=2):
    a = CScript([pk, OP_CHECKSIG])
    b = common.recovery_leaf(csv, [pk, OP_CHECKSIG])
    return p2mr.build_tree([("A", a), ("B", b)])


def fake_spend(tree, sats=100_000, sequence=common.SEQUENCE_RBF):
    utxo = common.Utxo(FAKE_TXID, 0, sats, bytes(tree.scriptPubKey))
    dest = bytes.fromhex("5120" + "22" * 32)
    tx = common.make_tx([utxo], [common.CTxOut(sats - 2000, CScript(dest))], sequence)
    return utxo, tx


class TestKeystore(TmpKeystore):
    def test_counter_is_reserved_and_never_reused(self):
        self.ks.new_key("k")
        _, c0 = self.ks.sign("k", b"\x01" * 32)
        _, c1 = self.ks.sign("k", b"\x02" * 32)
        self.assertEqual((c0, c1), (0, 1))
        # A fresh process (new Keystore object, empty caches) continues from disk.
        again = Keystore(self.ks.path)
        self.assertEqual(again.next_counter("k"), 2)
        self.assertEqual(again.sign("k", b"\x03" * 32)[1], 2)

    def test_counter_persisted_even_if_signing_crashes(self):
        self.ks.new_key("k")
        orig = ks_mod.shrincs.shrincs_sign

        def boom(*a, **kw):
            raise RuntimeError("crash after reservation")
        ks_mod.shrincs.shrincs_sign = boom
        try:
            with self.assertRaises(RuntimeError):
                self.ks.sign("k", b"\x01" * 32)
        finally:
            ks_mod.shrincs.shrincs_sign = orig
        self.assertEqual(Keystore(self.ks.path).next_counter("k"), 1)  # counter 0 burned, not reused

    def test_exhausted_key_signs_statelessly(self):
        self.ks.new_key("small", structure=(0, 2))  # counters 0..2
        for i in range(3):
            self.assertEqual(self.ks.sign("small", bytes([i]) * 32)[1], i)
        sig, ctr = self.ks.sign("small", b"\x09" * 32)
        self.assertIsNone(ctr)
        self.assertEqual(len(sig), ks_mod.STATELESS_SIG_SIZE)
        self.assertTrue(ks_mod.verify(self.ks.pubkey("small"), b"\x09" * 32, sig))

    def test_duplicate_key_id_refused(self):
        self.ks.new_key("k")
        with self.assertRaises(KeystoreError):
            self.ks.new_key("k")

    def test_secrets(self):
        self.ks.put_secret("pw", "abcd")
        self.assertEqual(Keystore(self.ks.path).get_secret("pw"), "abcd")


class TestSigSize(unittest.TestCase):
    def test_formula_matches_reference_signer(self):
        seed = bytes(range(48))
        sk, pk = Keystore._keygen(seed, ks_mod.DEFAULT_STRUCTURE)
        for ctr in (0, 1, 7, 8, 15, 31, 62, 63, 64):
            sig = ks_mod.shrincs.shrincs_sign(b"m" * 32, b"", sk, ctr, None)
            self.assertEqual(len(sig), ks_mod.stateful_sig_size(ctr), f"counter {ctr}")
        self.assertEqual(ks_mod.stateful_sig_size(0), 548)
        self.assertEqual(ks_mod.stateful_sig_size(64), 1563)


class TestP2MR(TmpKeystore):
    def test_tree_address_control_block(self):
        pk = self.ks.new_key("k")
        tree = single_key_tree(pk)
        addr = p2mr.address_of(tree)
        self.assertTrue(addr.startswith("tb1z"))
        self.assertEqual(p2mr.program_of_address(addr), tree.merkle_root)
        for name in ("A", "B"):
            leaf = tree.leaves[name]
            cb = p2mr.control_block(leaf)
            self.assertEqual(cb[0], 0xc3)  # leaf version 0xc2 | 1
            self.assertEqual(len(cb), 33)
            self.assertTrue(p2mr.verify_control_block(leaf.script, cb, tree.merkle_root))
            self.assertFalse(p2mr.verify_control_block(leaf.script, cb, b"\x00" * 32))

    def test_single_leaf_tree_refused(self):
        with self.assertRaises(ValueError):
            p2mr.build_tree([("A", CScript([OP_CHECKSIG]))])

    def test_sign_leaf_commits_to_outputs(self):
        pk = self.ks.new_key("k")
        tree = single_key_tree(pk)
        utxo, tx = fake_spend(tree)
        leaf = tree.leaves["A"]
        sig, ctr = p2mr.sign_leaf(self.ks, "k", tx, [utxo.as_spent_output()], 0, leaf)
        self.assertEqual(ctr, 0)
        self.assertEqual(sig[-1], p2mr.SIGHASH_ALL)
        msg = p2mr.leaf_sighash(tx, [utxo.as_spent_output()], 0, leaf)
        self.assertTrue(p2mr.verify_leaf_sig(pk, sig, msg))
        tx.vout[0].nValue -= 1  # any change to the outputs invalidates the signature
        msg2 = p2mr.leaf_sighash(tx, [utxo.as_spent_output()], 0, leaf)
        self.assertFalse(p2mr.verify_leaf_sig(pk, sig, msg2))

    def test_vsize_estimate_matches_real_witness(self):
        pk = self.ks.new_key("k")
        tree = single_key_tree(pk)
        utxo, tx = fake_spend(tree)
        leaf = tree.leaves["A"]
        expected = self.ks.expected_sig_size("k")
        est = common.vsize_with_witness(tx, [[expected, len(leaf.script), 33]])
        sig, _ = p2mr.sign_leaf(self.ks, "k", tx, [utxo.as_spent_output()], 0, leaf)
        self.assertEqual(len(sig), expected)
        w = common.CTxInWitness()
        w.scriptWitness.stack = [sig, bytes(leaf.script), p2mr.control_block(leaf)]
        tx.wit.vtxinwit = [w]
        self.assertEqual(tx.get_vsize(), est)

    def test_build_outputs_ordering_and_dust(self):
        pay = common.Payment(b"\x51\x20" + b"\x01" * 32, 1000, "pay")
        sweep = common.Payment(b"\x51\x20" + b"\x02" * 32, None, "sweep")
        ret = common.op_return_output(b"PQAT")
        outs, labels = common.build_outputs(10_000, [pay], [ret], sweep, fee=500)
        self.assertEqual([o.nValue for o in outs], [1000, 8500, 0])
        self.assertEqual(labels, ["pay", "sweep", "OP_RETURN"])
        with self.assertRaises(common.LockError):
            common.build_outputs(1_700, [pay], [], sweep, fee=500)


class TestRobustness(unittest.TestCase):
    """Fixes from review: remainder handling, fee/counter race, CLI module isolation."""

    def setUp(self):
        from tests import fakes
        self.tmp = fakes.tmpdir()
        self.ctx = fakes.make_ctx(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bare_to_and_change_both_claiming_remainder_refused(self):
        pay = common.Payment(b"\x51\x20" + b"\x01" * 32, None, "bare --to")
        change = common.Payment(b"\x51\x20" + b"\x02" * 32, None, "vault change")
        with self.assertRaises(common.LockError):
            common.build_outputs(10_000, [pay], [], change, fee=500)
        with self.assertRaises(common.LockError):
            common.remainder_target(self.ctx, [pay], change)

    def test_fixed_payments_only_sweep_rest_to_wallet(self):
        pay = common.Payment(b"\x51\x20" + b"\x01" * 32, 1000, "pay")
        target = common.remainder_target(self.ctx, [pay])
        self.assertIsNotNone(target)
        self.assertIn("P2MR wallet", target.label)
        self.assertTrue(common.is_p2mr_spk(target.spk))  # leftovers stay in a quantum-safe output
        self.assertIsNone(common.remainder_target(self.ctx, [common.Payment(b"x", None, "bare")]))

    def test_counter_moved_refuses_without_reserving(self):
        ks = self.ctx.keystore
        ks.new_key("k")
        with self.assertRaises(ks_mod.CounterMoved):
            ks.sign("k", b"\x01" * 32, expect_counter=5)
        self.assertEqual(ks.next_counter("k"), 0)  # nothing reserved
        self.assertEqual(ks.sign("k", b"\x01" * 32, expect_counter=0)[1], 0)

    def test_spend_single_replans_when_another_process_signs(self):
        ks = self.ctx.keystore
        pk = ks.new_key("k")
        lock = common.Lock.create(self.ctx.cfg, "race", "test",
                                  [("A", CScript([pk, OP_CHECKSIG]), "key"),
                                   ("B", common.recovery_leaf(2, [pk, OP_CHECKSIG]), "recovery")],
                                  keys={"owner": common.key_record(ks, "k")}, params={}, recovery_blocks=2)
        self.ctx.node.add_utxo(FAKE_TXID, 0, 100_000, lock.spk)
        other = Keystore(ks.path)  # a second process using the same keystore file
        orig = ks.sign
        calls = []

        def racing_sign(*a, **kw):
            if not calls:
                other.sign("k", b"\xee" * 32)  # takes counter 0 between fee planning and signing
            calls.append(kw.get("expect_counter"))
            return orig(*a, **kw)
        ks.sign = racing_sign
        res = common.spend_single(self.ctx, lock, leaf_name="A", signer_key_id="k", title="race")
        self.assertEqual(calls, [0, 1])  # first attempt refused, re-planned for counter 1
        self.assertIn("counter 1", res["signatures"][0])
        self.assertEqual(ks.next_counter("k"), 2)
        from test_framework.messages import tx_from_hex
        tx = tx_from_hex(res["tx_hex"])
        sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        self.assertEqual(len(sig), ks_mod.stateful_sig_size(1) + 1)
        # the fee was sized for the signature actually used: exactly 1 sat/vB
        self.assertEqual(100_000 - sum(o.nValue for o in tx.vout), tx.get_vsize())

    def test_broken_lock_module_does_not_break_cli(self):
        import importlib
        from shrincstx import cli
        real = importlib.import_module

        def fake_import(name, package=None):
            if name == ".locks.attest":
                raise SyntaxError("simulated broken module")
            return real(name, package)
        cli.importlib.import_module = fake_import
        try:
            parser = cli.build_parser()
        finally:
            cli.importlib.import_module = real
        cmds = parser._subparsers._group_actions[0].choices
        self.assertIn("pwlock", cmds)
        self.assertNotIn("attest", cmds)


if __name__ == "__main__":
    unittest.main()
