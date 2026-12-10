"""Offline tests of pwlock: lock creation, leaf A spends (signed and bare), leaf B recovery."""
import contextlib
import hashlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakes  # noqa: E402  (sets up sys.path for shrincstx and test_framework)
from shrincstx import p2mr  # noqa: E402
from shrincstx.locks import common, pwlock  # noqa: E402
from test_framework.messages import tx_from_hex  # noqa: E402

PW = b"correct horse battery staple"
FUND_TXID = "ab" * 32
FUND_SATS = 100_000


class PwlockCase(unittest.TestCase):
    def setUp(self):
        self.dir = fakes.tmpdir()
        self.ctx = fakes.make_ctx(self.dir.name, dry_run=True)

    def tearDown(self):
        self.dir.cleanup()

    def fund(self, lock, sats=FUND_SATS, confirmations=1, vout=0, txid=FUND_TXID):
        self.ctx.node.add_utxo(txid, vout, sats, lock.spk, confirmations)
        return p2mr.spent_output(sats, lock.spk)

    def decode(self, result):
        tx = tx_from_hex(result["tx_hex"])
        return tx, tx.wit.vtxinwit[0].scriptWitness.stack

    def check_cb(self, lock, leaf_name, stack):
        leaf = lock.leaf(leaf_name)
        self.assertEqual(stack[-2], bytes(leaf.script))
        self.assertEqual(stack[-1][0], 0xc3)
        self.assertTrue(p2mr.verify_control_block(stack[-2], stack[-1], lock.program))

    def check_sig(self, lock, leaf_name, tx, sig, spent):
        pk = bytes.fromhex(lock.data["keys"]["owner"]["pubkey"])
        msg = p2mr.leaf_sighash(tx, [spent], 0, lock.leaf(leaf_name))
        self.assertTrue(p2mr.verify_leaf_sig(pk, sig, msg))


class TestSigned(PwlockCase):
    def test_new_spend_recover(self):
        res = pwlock.new(self.ctx, "s1", "sig", PW, recovery_blocks=10)
        self.assertTrue(res["address"].startswith("tb1z"))
        lock = common.Lock.load(self.ctx.cfg, "s1")
        self.assertEqual(lock.data["params"]["variant"], "sig")
        self.assertEqual(lock.data["params"]["password_sha256"], hashlib.sha256(PW).hexdigest())
        self.assertIsNone(lock.data["params"]["password_secret"])
        self.assertEqual(lock.key_id("owner"), "s1-owner")
        self.assertIn("OP_EQUALVERIFY", lock.data["leaves"]["A"]["asm"])
        self.assertIn("OP_CHECKSEQUENCEVERIFY", lock.data["leaves"]["B"]["asm"])
        with self.assertRaises(common.LockError):  # lock file already exists
            pwlock.new(self.ctx, "s1", "sig", PW)

        spent = self.fund(lock)
        # Wrong password: refused before any signing (counter untouched).
        with self.assertRaisesRegex(common.LockError, "wrong password"):
            pwlock.spend(self.ctx, "s1", b"wrong")
        self.assertEqual(self.ctx.keystore.next_counter("s1-owner"), 0)

        res = pwlock.spend(self.ctx, "s1", PW, op_return=b"hello")
        tx, stack = self.decode(res)
        self.assertEqual(len(stack), 4)  # sig, pw, script, control block
        sig, pw = stack[0], stack[1]
        self.assertEqual(hashlib.sha256(pw).hexdigest(), lock.data["params"]["password_sha256"])
        self.check_cb(lock, "A", stack)
        self.check_sig(lock, "A", tx, sig, spent)
        self.assertEqual(tx.vin[0].nSequence, common.SEQUENCE_RBF)
        self.assertEqual(bytes(tx.vout[-1].scriptPubKey), b"\x6a\x05hello")  # OP_RETURN last
        self.assertEqual(tx.vout[-1].nValue, 0)
        self.assertEqual(self.ctx.node.sent, [])  # dry run

        # Recovery: refused while too shallow, then with nSequence == csv.
        with self.assertRaisesRegex(common.LockError, "unlocks after 10"):
            pwlock.recover(self.ctx, "s1")
        self.ctx.node.utxos.clear()
        spent = self.fund(lock, confirmations=10, txid="cd" * 32)
        res = pwlock.recover(self.ctx, "s1")
        tx, stack = self.decode(res)
        self.assertEqual(len(stack), 3)  # sig, script, control block
        self.assertEqual(tx.vin[0].nSequence, 10)
        self.check_cb(lock, "B", stack)
        self.check_sig(lock, "B", tx, stack[0], spent)

    def test_broadcast_spend_and_password_sources(self):
        pwfile = os.path.join(self.dir.name, "pw.txt")
        with open(pwfile, "wb") as f:
            f.write(PW + b"\n")
        self.assertEqual(pwlock.read_password_file(pwfile), PW)
        pwlock.new(self.ctx, "s2", "sig", PW, owner_key="alice")
        lock = common.Lock.load(self.ctx.cfg, "s2")
        self.assertEqual(lock.key_id("owner"), "alice")
        spent = self.fund(lock)
        self.ctx.dry_run = False
        dest = self.ctx.node.new_wallet_address()
        res = pwlock.spend(self.ctx, "s2", pwlock.read_password_file(pwfile), to=[dest])
        self.assertEqual(len(self.ctx.node.sent), 1)
        tx, stack = self.decode(res)
        self.assertEqual(res["txid"], tx.txid_hex)
        self.assertEqual(stack[1], PW)
        self.check_sig(lock, "A", tx, stack[0], spent)
        self.assertEqual(len(tx.vout), 1)
        self.assertEqual(bytes(tx.vout[0].scriptPubKey), self.ctx.node.address_spk(dest))
        self.assertTrue(any("password is now public" in w for w in res["warnings"]))
        lock = common.Lock.load(self.ctx.cfg, "s2")
        self.assertTrue(lock.data["spends"][-1]["broadcast"])
        self.assertTrue(pwlock.show(self.ctx, "s2")["warnings"])

    def test_password_limits(self):
        with self.assertRaises(common.LockError):
            pwlock.new(self.ctx, "x", "sig", b"")
        with self.assertRaises(common.LockError):
            pwlock.new(self.ctx, "x", "sig", b"a" * (pwlock.MAX_PASSWORD + 1))
        with self.assertRaises(common.LockError):
            pwlock.new(self.ctx, "x", "nope", PW)
        self.assertFalse(os.path.exists(common.Lock.path_for(self.ctx.cfg, "x")))
        self.assertFalse(self.ctx.keystore.has("x-owner"))  # checks come before key generation


class TestBare(PwlockCase):
    def test_random_bare_spend(self):
        res = pwlock.new(self.ctx, "b1", "bare", random=True)
        self.assertTrue(any("front" in w or "mempool" in w for w in res["warnings"]))
        lock = common.Lock.load(self.ctx.cfg, "b1")
        secret_name = lock.data["params"]["password_secret"]
        secret = self.ctx.keystore.get_secret(secret_name)
        self.assertEqual(len(bytes.fromhex(secret)), 32)
        self.assertEqual(hashlib.sha256(bytes.fromhex(secret)).hexdigest(), lock.data["params"]["password_sha256"])
        with open(lock.path) as f:
            self.assertNotIn(secret, f.read())  # the secret is in the keystore only
        self.assertEqual(lock.data["leaves"]["A"]["asm"].split()[-1], "OP_EQUAL")

        spent = self.fund(lock)
        with self.assertRaisesRegex(common.LockError, "wrong password"):
            pwlock.spend(self.ctx, "b1", PW)
        res = pwlock.spend(self.ctx, "b1", use_stored=True, op_return=b"\x01\x02")
        self.assertTrue(any("NOT signed" in w for w in res["warnings"]))
        tx, stack = self.decode(res)
        self.assertEqual(len(stack), 3)  # pw, script, control block: no signature
        self.assertEqual(stack[0], bytes.fromhex(secret))
        self.check_cb(lock, "A", stack)
        self.assertEqual(bytes(tx.vout[-1].scriptPubKey), b"\x6a\x02\x01\x02")
        self.assertEqual(self.ctx.keystore.next_counter("b1-owner"), 0)  # nothing signed

        # The bare lock still has an owner key for leaf B (default 576 blocks).
        self.assertEqual(lock.data["recovery_blocks"], common.DEFAULT_RECOVERY_BLOCKS)
        with self.assertRaises(common.LockError):
            pwlock.recover(self.ctx, "b1")
        self.ctx.node.utxos.clear()
        spent = self.fund(lock, confirmations=common.DEFAULT_RECOVERY_BLOCKS)
        self.ctx.dry_run = False
        res = pwlock.recover(self.ctx, "b1")
        tx, stack = self.decode(res)
        self.assertEqual(tx.vin[0].nSequence, common.DEFAULT_RECOVERY_BLOCKS)
        self.check_sig(lock, "B", tx, stack[0], spent)
        self.assertEqual(len(self.ctx.node.sent), 1)

    def test_use_stored_without_secret_refused(self):
        pwlock.new(self.ctx, "b2", "bare", b"short")
        with self.assertRaisesRegex(common.LockError, "no stored password"):
            pwlock.spend(self.ctx, "b2", use_stored=True)


class TestCli(unittest.TestCase):
    def test_parser(self):
        # Only pwlock's own subcommands, so this test does not depend on the other lock modules.
        import argparse
        p = argparse.ArgumentParser(prog="stx")
        pwlock.register(p.add_subparsers(dest="command", required=True))
        a = p.parse_args(["pwlock", "new", "n", "--type", "bare", "--random", "--recovery-blocks", "5"])
        self.assertEqual((a.type, a.random, a.recovery_blocks), ("bare", True, 5))
        a = p.parse_args(["pwlock", "spend", "n", "--use-stored", "--to", "tb1qx:1000", "--op-return-text", "hi"])
        self.assertEqual((a.to, a.op_return_text, a.fee_rate), (["tb1qx:1000"], "hi", 1.0))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            p.parse_args(["pwlock", "new", "n", "--random", "--password", "x"])


if __name__ == "__main__":
    unittest.main()
