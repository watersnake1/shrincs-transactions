"""Offline tests of named P2MR wallets, extra receive addresses, spending across them, and quantum-safe PSBTs."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import tmpdir  # noqa: E402
from test_attest import chain_ctx  # noqa: E402

from shrincstx import p2mr, pqwallet, psbt  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.locks.common import LockError, Payment  # noqa: E402
from shrincstx.node import NodeError  # noqa: E402
from test_framework.messages import CTxOut, tx_from_hex  # noqa: E402
from test_framework.script import CScript  # noqa: E402


def check_witnesses(test, tx, spent):
    """Every input: its leaf commits to the coin's own P2MR address and its SHRINCS signature verifies."""
    for i, w in enumerate(tx.wit.vtxinwit):
        sig, script, cb = w.scriptWitness.stack
        program = bytes(spent[i].scriptPubKey)[2:]
        test.assertTrue(p2mr.verify_control_block(script, cb, program), f"input {i} control block")
        pk = psbt._single_key(script)
        leaf = type("Leaf", (), {"script": CScript(script), "version": cb[0] & 0xfe})
        test.assertTrue(p2mr.verify_input_sig(pk, sig, tx, spent, i, leaf), f"input {i} signature")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = chain_ctx(self.tmp.name)
        self.node = self.ctx.node
        self.wallet = common.wallet_lock(self.ctx)

        def no_bridge_wallet(*a, **k):
            raise NodeError("no bitcoind wallet in this test")
        self.node.wallet_call = no_bridge_wallet

    def tearDown(self):
        self.tmp.cleanup()

    def spent_of(self, tx):
        out = []
        for vin in tx.vin:
            raw = tx_from_hex(self.node.txs[f"{vin.prevout.hash:064x}"])
            out.append(raw.vout[vin.prevout.n])
        return out


class TestNamedWallets(Base):
    def test_create_and_select(self):
        res = pqwallet.create_wallet(self.ctx, "savings")
        self.assertTrue(res["address"].startswith("tb1z"))
        names = [w.name for w in pqwallet.wallets(self.ctx)]
        self.assertEqual(names, ["wallet", "savings"])  # the default first
        sctx = pqwallet.ctx_for(self.ctx, "savings")
        s = common.wallet_lock(sctx)
        self.assertEqual((s.name, s.key_id("main"), s.key_id("backup")), ("savings", "savings-main", "savings-backup"))
        self.assertNotEqual(s.address, self.wallet.address)
        self.assertIs(sctx.keystore, self.ctx.keystore)  # same keystore and node, other wallet
        self.assertEqual(common.wallet_lock(self.ctx).name, "wallet")  # ctx itself is unchanged
        for bad in ("savings", "1abc", "a.gen2", "has space", ""):
            with self.assertRaises(LockError):
                pqwallet.create_wallet(self.ctx, bad)

    def test_rotation_leaves_named_wallets_alone(self):
        pqwallet.create_wallet(self.ctx, "savings")
        self.node.fund(self.wallet.spk, 300_000)
        pqwallet.rotate(self.ctx)
        self.assertEqual(sorted(w.name for w in pqwallet.wallets(self.ctx)), ["savings", "wallet"])


class TestAddresses(Base):
    def test_new_address_is_derived_from_the_keystore(self):
        a1 = pqwallet.new_address(self.ctx, label="shop")
        a2 = pqwallet.new_address(self.ctx)
        fam = pqwallet.addresses(self.ctx, self.wallet)
        self.assertEqual([lk.address for lk in fam], [self.wallet.address, a1["address"], a2["address"]])
        self.assertEqual(len({lk.address for lk in fam}), 3)
        for lk in fam:  # leaf A is the wallet's own and keeps its 33-byte control block
            self.assertEqual(lk.data["leaves"]["A"]["script"], self.wallet.data["leaves"]["A"]["script"])
            self.assertEqual(len(p2mr.control_block(lk.leaf("A"))), 33)
        # Rebuild address #1 from the keystore alone: same nonce, same tree, same address.
        nonce = pqwallet._address_nonce(self.ctx.keystore, self.wallet.key_id("main"), 1)
        self.assertIn(nonce.hex(), fam[1].data["leaves"]["C"]["script"])
        tree = p2mr.build_tree([("A", bytes.fromhex(self.wallet.data["leaves"]["A"]["script"])),
                                ("B", bytes.fromhex(self.wallet.data["leaves"]["B"]["script"])),
                                ("C", bytes.fromhex(fam[1].data["leaves"]["C"]["script"]))])
        self.assertEqual(p2mr.address_of(tree), a1["address"])
        self.assertEqual(fam[1].data["params"]["label"], "shop")

    def test_payment_spends_coins_at_several_addresses(self):
        pqwallet.new_address(self.ctx)
        pqwallet.new_address(self.ctx)
        fam = pqwallet.addresses(self.ctx, self.wallet)
        for lk, sats in zip(fam, (100_000, 150_000, 200_000)):
            self.node.fund(lk.spk, sats)
        dest = pqwallet.create_wallet(self.ctx, "savings")["address"]
        before = self.ctx.keystore.next_counter("wallet-main")
        res = pqwallet.pay(self.ctx, [Payment(self.node.address_spk(dest), 400_000, dest)])
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual(len(tx.vin), 3)
        check_witnesses(self, tx, self.spent_of(tx))
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main"), before + 3)  # one key, one counter each
        self.assertEqual(bytes(tx.vout[1].scriptPubKey), self.wallet.spk)  # change to the main address
        # the payment to the other wallet is recorded there, so it is spendable before the explorer sees it
        savings = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings"))
        self.assertEqual([(f["txid"], f["vout"], f["sats"]) for f in savings.data["fundings"]],
                         [(res["txid"], 0, 400_000)])
        self.assertEqual(sum(u.sats for u in pqwallet.utxos(pqwallet.ctx_for(self.ctx, "savings"))), 400_000)

    def test_rotation_moves_coins_at_extra_addresses(self):
        pqwallet.new_address(self.ctx)
        fam = pqwallet.addresses(self.ctx, self.wallet)
        self.node.fund(fam[0].spk, 100_000)
        self.node.fund(fam[1].spk, 200_000)
        pqwallet.rotate(self.ctx)
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual(len(tx.vin), 2)
        check_witnesses(self, tx, self.spent_of(tx))
        new = common.wallet_lock(self.ctx)
        self.assertEqual(pqwallet.addresses(self.ctx, new), [new])  # old addresses stay with the old key
        old = common.Lock.load(self.ctx.cfg, "wallet.gen1")
        self.assertEqual(len(pqwallet.addresses(self.ctx, old)), 2)


class TestPsbt(Base):
    def make(self, sats=120_000, op_return=None):
        self.node.fund(self.wallet.spk, 500_000)
        dest = pqwallet.create_wallet(self.ctx, "savings")["address"]
        trailing = [common.op_return_output(op_return)] if op_return else []
        ps, plan = psbt.create(self.ctx, [Payment(self.node.address_spk(dest), sats, dest)], trailing=trailing,
                               fee_rate=2, note="rent")
        return ps, plan, dest

    def test_create_round_trip_sign_broadcast(self):
        before = self.ctx.keystore.next_counter("wallet-main")
        ps, plan, dest = self.make(op_return=b"hello")
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main"), before)  # creating signs nothing
        again = psbt.Psbt.parse(ps.to_base64())
        self.assertEqual(again.serialize(), ps.serialize())
        self.assertEqual(again.meta["wallet"], "wallet")
        self.assertEqual(again.meta["note"], "rent")
        self.assertEqual(again.status(), "unsigned")
        path = psbt.save(self.ctx.cfg, again)
        self.assertEqual(os.path.dirname(path), os.path.join(self.tmp.name, "psbts"))
        d = psbt.describe(self.ctx, again)
        self.assertEqual(d["inputs"][0]["owner"], "wallet")
        self.assertTrue(d["inputs"][0]["node"].startswith("unspent"))
        self.assertIn("wallet-main", d["inputs"][0]["status"])
        self.assertEqual(d["outputs"][0]["address"], dest)
        self.assertEqual(d["outputs"][0]["ours"], "savings (p2mr-wallet)")
        self.assertEqual(d["outputs"][2]["address"], "OP_RETURN 'hello'")
        self.assertGreaterEqual(d["fee_rate"], 2.0)  # sized with counter slack: still >= 2 once signed

        ps2, _ = psbt.load(self.ctx.cfg, path)
        res = psbt.sign(self.ctx, ps2)
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main"), before + 1)
        self.assertEqual(ps2.status(), "ready to broadcast")
        self.assertIn("stateful counter", res["signatures"][0])
        tx = ps2.extract()
        self.assertEqual(tx.txid_hex, ps.txid)  # signing adds witnesses only
        check_witnesses(self, tx, [ps2.witness_utxo(0)])
        self.assertGreaterEqual((plan["fee"]) / tx.get_vsize(), 2.0)
        b = psbt.broadcast(self.ctx, ps2)
        self.assertEqual(b["txid"], ps.txid)
        self.assertEqual(tx_from_hex(self.node.sent[-1]).txid_hex, ps.txid)
        self.assertEqual(ps2.meta["broadcast"], ps.txid)
        self.assertEqual(ps2.status(), "broadcast")
        change = [f for f in common.wallet_lock(self.ctx).data["fundings"] if f["txid"] == ps.txid]
        self.assertEqual(len(change), 1)  # change recorded in the wallet

    def test_refuses_bad_leaf_and_spent_coin_without_using_a_counter(self):
        ps, _, _ = self.make()
        before = self.ctx.keystore.next_counter("wallet-main")
        # a leaf that does not commit to the coin's address
        bad = psbt.Psbt.parse(ps.to_base64())
        (cb, script, ver), = bad.leaves(0)
        del bad.inputs[0][psbt.prop_key(psbt.SUB_LEAF, cb)]
        bad.add_leaf(0, bytes([cb[0]]) + bytes(32), script, ver)
        with self.assertRaisesRegex(LockError, "does not commit"):
            psbt.sign(self.ctx, bad)
        # a coin that is gone
        vin = ps.tx.vin[0]
        self.node.utxos.pop((f"{vin.prevout.hash:064x}", vin.prevout.n))
        with self.assertRaisesRegex(LockError, "spent or unknown"):
            psbt.sign(self.ctx, psbt.Psbt.parse(ps.to_base64()))
        self.assertEqual(self.ctx.keystore.next_counter("wallet-main"), before)

    def test_foreign_input_and_fields_survive(self):
        ps, _, _ = self.make()
        # someone else's P2MR input, with no leaf we can sign, and fields from other software
        from test_framework.messages import COutPoint, CTxIn
        other_spk = bytes([0x52, 0x20]) + b"\x77" * 32
        txid = self.node.fund(other_spk, 50_000)
        ps.tx.vin.append(CTxIn(COutPoint(int(txid, 16), 0), nSequence=0xfffffffd))
        ps.inputs.append({})
        ps.set_witness_utxo(1, CTxOut(50_000, CScript(other_spk)))
        ps.glob[b"\xfc\x05other\x01"] = b"keep me"
        ps.inputs[1][b"\x99"] = b"unknown field"
        again = psbt.Psbt.parse(ps.to_base64())
        self.assertEqual(again.glob[b"\xfc\x05other\x01"], b"keep me")
        res = psbt.sign(self.ctx, again)
        self.assertEqual(len(res["signatures"]), 1)
        self.assertEqual(again.status(), "signed 1/2")
        self.assertIn("another signer", res["status"])
        with self.assertRaisesRegex(LockError, "not signed yet"):
            again.extract()
        third = psbt.Psbt.parse(again.to_base64())
        self.assertEqual(third.inputs[1][b"\x99"], b"unknown field")
        self.assertIsNotNone(third.final_witness(0))
        with self.assertRaisesRegex(LockError, "nothing to sign"):
            psbt.sign(self.ctx, third)

    def test_parse_rejects_garbage(self):
        for bad in ("hello", "cHNidP8=", "00"):
            with self.assertRaises(LockError):
                psbt.Psbt.parse(bad)


if __name__ == "__main__":
    unittest.main()
