"""Offline tests of P2MR wallet rotation: fresh keys, every coin moved, old wallet retired, resumable."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import tmpdir  # noqa: E402
from test_attest import chain_ctx  # noqa: E402

from shrincstx import pqwallet  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.locks.common import Lock  # noqa: E402
from shrincstx.node import NodeError  # noqa: E402
from test_framework.messages import tx_from_hex  # noqa: E402


class TestRotate(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = chain_ctx(self.tmp.name)
        self.old = common.wallet_lock(self.ctx)

        def no_bridge_wallet(*a, **k):
            raise NodeError("no bitcoind wallet in this test")
        self.ctx.node.wallet_call = no_bridge_wallet

    def tearDown(self):
        self.tmp.cleanup()

    def coins(self, *amounts):
        for sats in amounts:
            self.ctx.node.fund(self.old.spk, sats)

    def test_rotate_moves_every_coin_and_retires_old(self):
        self.coins(300_000, 200_000, 50_000)
        res = pqwallet.rotate(self.ctx)
        new = common.wallet_lock(self.ctx)
        self.assertNotEqual(new.address, self.old.address)
        self.assertEqual(new.key_id("main"), "wallet-main-g2")
        self.assertEqual(new.key_id("backup"), self.old.key_id("backup"))  # kept by default
        self.assertEqual(new.data["params"]["generation"], 2)
        tx = tx_from_hex(self.ctx.node.sent[-1])
        self.assertEqual(len(tx.vin), 3)
        self.assertEqual(len(tx.vout), 1)
        self.assertEqual(bytes(tx.vout[0].scriptPubKey), new.spk)
        self.assertEqual(pqwallet.utxos(self.ctx, new)[0].sats, tx.vout[0].nValue)
        archive = Lock.load(self.ctx.cfg, "wallet.gen1")
        self.assertEqual(archive.address, self.old.address)
        self.assertEqual(archive.data["params"]["successor"], new.address)
        self.assertFalse(Lock.exists(self.ctx.cfg, "wallet.next"))
        self.assertIn("550000 sats in 3 coin(s)", res["moved"])
        # the new wallet spends with the new key, starting at counter 0
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main-g2"), 0)

    def test_second_rotation_and_options(self):
        self.coins(400_000)
        pqwallet.rotate(self.ctx)
        pqwallet.rotate(self.ctx, hybrid=True, new_backup=True, recovery_blocks=10)
        w = common.wallet_lock(self.ctx)
        self.assertEqual(w.data["params"]["generation"], 3)
        self.assertEqual(self.ctx.keystore.kind(w.key_id("main")), "hybrid")
        self.assertEqual(w.key_id("backup"), "wallet-backup-g3")
        self.assertEqual(w.data["recovery_blocks"], 10)
        self.assertEqual([lk.name for lk in pqwallet.retired(self.ctx)], ["wallet.gen1", "wallet.gen2"])

    def test_dry_run_then_resume_uses_same_wallet(self):
        self.coins(300_000)
        self.ctx.dry_run = True
        res = pqwallet.rotate(self.ctx)
        self.assertEqual(self.ctx.node.sent, [])
        self.assertEqual(common.wallet_lock(self.ctx).address, self.old.address)  # not switched
        prepared = res["new_wallet"]
        self.ctx.dry_run = False
        res = pqwallet.rotate(self.ctx)
        self.assertIn("resumed", res)
        self.assertEqual(common.wallet_lock(self.ctx).address, prepared)

    def test_interrupted_after_switch(self):
        self.coins(300_000)
        pqwallet.rotate(self.ctx)
        w = common.wallet_lock(self.ctx)
        stale = Lock(Lock.path_for(self.ctx.cfg, "wallet.next"), dict(w.data))  # as if the remove never ran
        stale.save()
        res = pqwallet.rotate(self.ctx)
        self.assertEqual(res["title"], "rotation already complete")
        self.assertFalse(Lock.exists(self.ctx.cfg, "wallet.next"))

    def test_empty_wallet_rotates_without_a_transaction(self):
        res = pqwallet.rotate(self.ctx)
        self.assertEqual(res["transactions"], "none (no coins)")
        self.assertEqual(self.ctx.node.sent, [])
        self.assertEqual(common.wallet_lock(self.ctx).data["params"]["generation"], 2)

    def test_many_coins_are_batched(self):
        self.coins(*([20_000] * (pqwallet.SWEEP_BATCH + 2)))
        res = pqwallet.rotate(self.ctx)
        self.assertEqual(len(self.ctx.node.sent), 2)
        self.assertEqual(len(res["transactions"]), 2)

    def test_sweep_retired_and_balance_warning(self):
        self.coins(300_000)
        pqwallet.rotate(self.ctx)
        self.ctx.node.fund(self.old.spk, 70_000)  # someone pays the old address afterwards
        bal = pqwallet.balance(self.ctx)
        self.assertTrue(any("wallet.gen1" in w for w in bal["warnings"]))
        res = pqwallet.sweep_retired(self.ctx)
        tx = tx_from_hex(self.ctx.node.sent[-1])
        self.assertEqual(bytes(tx.vout[0].scriptPubKey), common.wallet_lock(self.ctx).spk)
        self.assertIn("70000 sats", res["moved"][0])
        self.assertEqual(pqwallet.sweep_retired(self.ctx)["title"], "no coins in retired wallets")

    def test_low_counter_warning(self):
        ks = self.ctx.keystore
        key = self.old.key_id("main")
        data = ks._read()
        data["keys"][key]["next_counter"] = 60  # 5 stateful signatures left (counters 60-64)
        ks._write(data)
        self.assertEqual(pqwallet.counters_left(ks, key), 5)
        self.assertTrue(any("stx wallet rotate" in w for w in pqwallet.balance(self.ctx)["warnings"]))


if __name__ == "__main__":
    unittest.main()
