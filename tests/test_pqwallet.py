"""The P2MR wallet: coins kept in a quantum-safe output, funding locks, change back to P2MR."""
import os
import sys
import unittest
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import fakes  # noqa: E402
from shrincstx import keystore as ks_mod  # noqa: E402
from shrincstx import p2mr, pqwallet  # noqa: E402
from shrincstx.locks import common, pwlock  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex  # noqa: E402
from test_framework.script import CScript  # noqa: E402

CLASSICAL = "tb1p" + "q" * 58  # placeholder, replaced in setUp with a valid v1 address


class ChainNode(fakes.FakeNode):
    """FakeNode that can also serve raw transactions and a bitcoind wallet balance."""

    def __init__(self):
        super().__init__()
        self.raw = {}
        self.balance = Decimal("0")
        self.sendall_calls = []

    def getrawtransaction(self, txid, verbose=True):
        if txid not in self.raw:
            from shrincstx.node import NodeError
            raise NodeError("No such mempool or blockchain transaction")
        return self.raw[txid] if not verbose else {"hex": self.raw[txid]}

    def wallet_call(self, method, *params):
        assert method == "getbalances"
        return {"mine": {"trusted": self.balance, "untrusted_pending": Decimal("0"), "immature": Decimal("0")}}

    def call(self, method, *params, wallet=None, named=False):
        assert method == "sendall"
        self.sendall_calls.append(params)
        addr = params[0].split('"')[1]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(0x33, 0))]
        tx.vout = [CTxOut(int(self.balance * 100_000_000) - 200, CScript(self.address_spk(addr)))]
        self.raw[tx.txid_hex] = tx.serialize().hex()
        self.balance = Decimal("0")
        return {"txid": tx.txid_hex, "complete": True}


class TestP2MRWallet(unittest.TestCase):
    def setUp(self):
        self.tmp = fakes.tmpdir()
        self.ctx = fakes.make_ctx(self.tmp.name)
        node = ChainNode()
        self.ctx.node, self.ctx.esplora = node, fakes.FakeEsplora(node)
        self.node = node
        self.wallet = common.wallet_lock(self.ctx)
        global CLASSICAL
        CLASSICAL = node.new_wallet_address()

    def tearDown(self):
        self.tmp.cleanup()

    def coin(self, sats, txid, conf=1):
        self.node.add_utxo(txid, 0, sats, self.wallet.spk, conf)

    def test_wallet_is_a_two_leaf_p2mr_lock(self):
        self.assertEqual(self.wallet.type, pqwallet.LOCK_TYPE)
        self.assertTrue(self.wallet.address.startswith("tb1z"))
        self.assertTrue(common.is_p2mr_spk(self.wallet.spk))
        self.assertEqual(set(self.wallet.data["leaves"]), {"A", "B"})
        lock, made = pqwallet.init(self.ctx)  # idempotent
        self.assertFalse(made)
        self.assertEqual(lock.address, self.wallet.address)

    def test_fund_pays_lock_and_keeps_change_in_p2mr(self):
        self.coin(1_000_000, "a1" * 32)
        pwlock.new(self.ctx, "pw", "sig", b"correct horse battery staple")
        target = common.Lock.load(self.ctx.cfg, "pw")
        res = pqwallet.fund(self.ctx, target, 200_000)
        tx = tx_from_hex(res["tx_hex"])
        self.assertEqual(len(tx.vin), 1)
        self.assertEqual(bytes(tx.vout[0].scriptPubKey), target.spk)
        self.assertEqual(tx.vout[0].nValue, 200_000)
        self.assertEqual(bytes(tx.vout[1].scriptPubKey), self.wallet.spk)  # change: back to the P2MR wallet
        self.assertTrue(all(common.is_p2mr_spk(o.scriptPubKey) for o in tx.vout))
        spent = [p2mr.spent_output(1_000_000, self.wallet.spk)]
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        pk = bytes.fromhex(self.wallet.data["keys"]["main"]["pubkey"])
        self.assertTrue(p2mr.verify_input_sig(pk, stack[0], tx, spent, 0, self.wallet.leaf("A")))
        self.assertEqual(1_000_000 - sum(o.nValue for o in tx.vout), tx.get_vsize())  # exactly 1 sat/vB
        reloaded = common.Lock.load(self.ctx.cfg, "pw")
        self.assertEqual(reloaded.data["fundings"][-1]["txid"], tx.txid_hex)
        self.assertEqual(reloaded.data["fundings"][-1]["vout"], 0)
        w = common.wallet_lock(self.ctx)
        self.assertTrue(any(f["txid"] == tx.txid_hex and f["vout"] == 1 for f in w.data["fundings"]))

    def test_pay_combines_coins_one_counter_per_input(self):
        self.coin(60_000, "b1" * 32)
        self.coin(70_000, "b2" * 32)
        before = self.ctx.keystore.next_counter("wallet-main")
        res = pqwallet.send(self.ctx, [f"{CLASSICAL}:100000"])
        tx = tx_from_hex(res["tx_hex"])
        self.assertEqual(len(tx.vin), 2)
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main"), before + 2)
        spent = [p2mr.spent_output(70_000, self.wallet.spk), p2mr.spent_output(60_000, self.wallet.spk)]
        pk = bytes.fromhex(self.wallet.data["keys"]["main"]["pubkey"])
        for i in range(2):
            sig = tx.wit.vtxinwit[i].scriptWitness.stack[0]
            self.assertTrue(p2mr.verify_input_sig(pk, sig, tx, spent, i, self.wallet.leaf("A")), f"input {i}")
            self.assertEqual(len(sig), ks_mod.stateful_sig_size(before + i) + 1)
        self.assertEqual(bytes(tx.vout[-1].scriptPubKey), self.wallet.spk)
        self.assertEqual(130_000 - sum(o.nValue for o in tx.vout), tx.get_vsize())

    def test_pay_refusals(self):
        with self.assertRaises(common.LockError):  # no coins
            pqwallet.send(self.ctx, [f"{CLASSICAL}:1000"])
        self.coin(5_000, "c1" * 32)
        with self.assertRaises(common.LockError):  # too little
            pqwallet.send(self.ctx, [f"{CLASSICAL}:10000"])
        with self.assertRaises(common.LockError):  # a bare --to would swallow the change
            pqwallet.send(self.ctx, [CLASSICAL])

    def test_lock_spend_change_goes_to_p2mr_wallet(self):
        pwlock.new(self.ctx, "pw2", "bare", b"open sesame open sesame")
        lock = common.Lock.load(self.ctx.cfg, "pw2")
        self.node.add_utxo("d1" * 32, 0, 50_000, lock.spk)
        res = pwlock.spend(self.ctx, "pw2", b"open sesame open sesame")
        tx = tx_from_hex(res["tx_hex"])
        self.assertEqual(bytes(tx.vout[0].scriptPubKey), self.wallet.spk)

    def test_faucet_coin_recorded_even_before_visible(self):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(0x44, 0))]
        tx.vout = [CTxOut(10_000_000, CScript(self.wallet.spk))]
        pqwallet.record_incoming(self.ctx, tx.txid_hex, "faucet")  # not visible yet: pending
        w = common.wallet_lock(self.ctx)
        self.assertTrue(any(f["txid"] == tx.txid_hex and f["vout"] is None for f in w.data["fundings"]))
        self.node.raw[tx.txid_hex] = tx.serialize().hex()
        self.node.add_utxo(tx.txid_hex, 0, 10_000_000, self.wallet.spk, 0)
        coins = pqwallet.utxos(self.ctx)
        self.assertEqual([c.outpoint for c in coins], [f"{tx.txid_hex}:0"])
        w = common.wallet_lock(self.ctx)
        self.assertFalse(any(f["vout"] is None for f in w.data["fundings"]))

    def test_sweep_moves_classical_coins_into_p2mr(self):
        self.node.balance = Decimal("0.5")
        res = pqwallet.sweep_node_wallet(self.ctx)
        self.assertIn(self.wallet.address, self.node.sendall_calls[0][0])
        w = common.wallet_lock(self.ctx)
        self.assertTrue(any(f["txid"] == res["txid"] and f["vout"] == 0 for f in w.data["fundings"]))
        self.assertEqual(pqwallet.sweep_node_wallet(self.ctx)["title"], "nothing to sweep")

    def test_recover_needs_p2mr_destination_and_maturity(self):
        self.coin(80_000, "e1" * 32, conf=1)
        pwlock.new(self.ctx, "dest", "sig", b"another long password!!")
        dest = common.Lock.load(self.ctx.cfg, "dest").address
        with self.assertRaises(common.LockError):
            pqwallet.recover(self.ctx, [CLASSICAL])  # classical destination refused
        with self.assertRaises(common.LockError):
            pqwallet.recover(self.ctx, [dest])  # not yet recovery_blocks deep
        self.node.utxos[("e1" * 32, 0)] = (80_000, self.wallet.spk, self.wallet.data["recovery_blocks"])
        res = pqwallet.recover(self.ctx, [dest])
        tx = tx_from_hex(res["tx_hex"])
        self.assertEqual(tx.vin[0].nSequence, self.wallet.data["recovery_blocks"])
        self.assertIn("B", res["leaf"])


if __name__ == "__main__":
    unittest.main()
