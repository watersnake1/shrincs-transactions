"""Offline tests of PQAT v2 envelopes and attest vaults: spend shape, signatures, chaining, verify."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import FakeEsplora, FakeNode, make_ctx, tmpdir  # noqa: E402

from shrincstx import envelope as env  # noqa: E402
from shrincstx import p2mr  # noqa: E402
from shrincstx.locks import attest as at  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.node import NodeError  # noqa: E402
from test_framework import segwit_addr  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex  # noqa: E402
from test_framework.script import CScript  # noqa: E402

PAY_ADDR = segwit_addr.encode_segwit_address("tb", 1, b"\x33" * 32)


class ChainNode(FakeNode):
    """FakeNode that keeps raw transactions (getrawtransaction) and 'mines' what it is sent:
    spent coins leave the UTXO set and the new outputs join it."""

    def __init__(self):
        super().__init__()
        self.txs = {}
        self._fund_n = 0

    def getrawtransaction(self, txid, verbose=True):
        if txid not in self.txs:
            raise NodeError(f"No such mempool or blockchain transaction {txid}")
        return {"txid": txid, "hex": self.txs[txid]} if verbose else self.txs[txid]

    def sendrawtransaction(self, tx_hex):
        txid = super().sendrawtransaction(tx_hex)
        tx = tx_from_hex(tx_hex)
        self.txs[txid] = tx_hex
        for vin in tx.vin:
            self.utxos.pop((f"{vin.prevout.hash:064x}", vin.prevout.n), None)
        for i, o in enumerate(tx.vout):
            if bytes(o.scriptPubKey)[:1] != b"\x6a":
                self.add_utxo(txid, i, o.nValue, bytes(o.scriptPubKey))
        return txid

    def fund(self, spk, sats):
        """A real (unsigned) funding tx paying spk, so verify() can fetch the prevout."""
        self._fund_n += 1
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(self._fund_n, 0))]
        tx.vout = [CTxOut(sats, CScript(bytes(spk)))]
        self.txs[tx.txid_hex] = tx.serialize().hex()
        self.add_utxo(tx.txid_hex, 0, sats, spk)
        return tx.txid_hex


def read_json(path):
    with open(path) as f:
        return json.load(f)


def chain_ctx(tmp, dry_run=False):
    ctx = make_ctx(tmp, dry_run=dry_run)
    ctx.node = ChainNode()
    ctx.esplora = FakeEsplora(ctx.node)
    return ctx


# ---------------------------------------------------------------------------
class TestEnvelope(unittest.TestCase):
    def test_round_trips(self):
        cases = [
            (env.KIND_TEXT, "héllo wörld".encode(), 0, "text", "héllo wörld"),
            (env.KIND_DOC_SHA256, b"\xaa" * 32, 0, "sha256", "aa" * 32),
            (env.KIND_NEXT_INDEX, b"\x02", env.FLAG_CHAIN, "next_index", 2),
            (env.KIND_NEXT_PROGRAM, b"\xbb" * 32, env.FLAG_CHAIN, "next_program", "bb" * 32),
            (env.KIND_RAW, b"\x00\x01\x02", 0, "raw", "000102"),
        ]
        for kind, body, flags, field, value in cases:
            data = env.encode(kind, body, flags)
            self.assertEqual(data[:7], b"PQAT" + bytes([2, kind, flags]))
            d = env.decode(data)
            self.assertEqual((d["kind"], d["body"], d["flags"], d[field]), (kind, body, flags, value))
            self.assertEqual(d["chain"], bool(flags))
            self.assertIn(d["kind_name"], env.describe(d))

    def test_size_limits(self):
        self.assertEqual(len(env.encode(env.KIND_RAW, b"x" * 73)), 80)
        with self.assertRaises(env.EnvelopeError):
            env.encode(env.KIND_RAW, b"x" * 74)
        big = env.encode(env.KIND_RAW, b"x" * 74, allow_large=True)
        self.assertTrue(env.decode(big)["large"])
        env.encode(env.KIND_RAW, b"x" * (env.MAX_LARGE - 7), allow_large=True)
        with self.assertRaises(env.EnvelopeError):
            env.encode(env.KIND_RAW, b"x" * (env.MAX_LARGE - 6), allow_large=True)

    def test_rejects(self):
        good = env.encode(env.KIND_TEXT, b"hi")
        bad = {
            "magic": b"PQAX" + good[4:],
            "short": b"PQAT\x02\x01",
            "v1": b"PQAT\x01" + good[5:],
            "v3": b"PQAT\x03" + good[5:],
            "kind0": b"PQAT\x02\x00\x00hi",
            "kind6": b"PQAT\x02\x06\x00hi",
            "flags": b"PQAT\x02\x01\x02hi",
            "doc31": b"PQAT\x02\x02\x00" + b"\x00" * 31,
            "doc33": b"PQAT\x02\x02\x00" + b"\x00" * 33,
            "idx2": b"PQAT\x02\x03\x01\x00\x01",
            "idx0": b"PQAT\x02\x03\x01",
            "prog31": b"PQAT\x02\x04\x01" + b"\x00" * 31,
            "text_empty": b"PQAT\x02\x01\x00",
            "text_not_utf8": b"PQAT\x02\x01\x00\xff\xfe",
            "raw_empty": b"PQAT\x02\x05\x00",
            "too_big": b"PQAT\x02\x05\x00" + b"x" * env.MAX_LARGE,
        }
        for name, data in bad.items():
            with self.subTest(name), self.assertRaises(env.EnvelopeError):
                env.decode(data)
        with self.assertRaises(env.EnvelopeError):
            env.encode(9, b"x")
        with self.assertRaises(env.EnvelopeError):
            env.encode(env.KIND_TEXT, b"x", flags=0x80)

    def test_op_return_extraction(self):
        data = env.encode(env.KIND_TEXT, b"hi")
        spk = bytes(common.op_return_output(data).scriptPubKey)
        self.assertEqual(env.op_return_data(spk), data)
        big = env.encode(env.KIND_RAW, b"y" * 600, allow_large=True)  # PUSHDATA2
        self.assertEqual(env.op_return_data(bytes(common.op_return_output(big).scriptPubKey)), big)
        self.assertIsNone(env.op_return_data(spk + b"\x01\x00"))   # two pushes
        self.assertIsNone(env.op_return_data(spk[:-1]))            # truncated
        self.assertIsNone(env.op_return_data(b"\x51\x20" + b"\x00" * 32))

        def tx_with(*outs):
            t = CTransaction()
            t.vout = list(outs)
            return t
        pay = CTxOut(1000, CScript(b"\x51\x20" + b"\x01" * 32))
        ret = common.op_return_output(data)
        self.assertEqual(env.from_tx(tx_with(pay, ret))[0], 1)
        for t in (tx_with(ret, pay), tx_with(pay, ret, ret), tx_with(pay)):
            with self.assertRaises(env.EnvelopeError):
                env.from_tx(t)


# ---------------------------------------------------------------------------
class VaultCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = chain_ctx(self.tmp.name)
        self.node = self.ctx.node

    def tearDown(self):
        self.tmp.cleanup()

    def make_vault(self, name="v1", sats=100_000, **kw):
        at.new(self.ctx, name, **kw)
        lock = common.Lock.load(self.ctx.cfg, name)
        if sats:
            self.node.fund(lock.spk, sats)
        return lock

    def check_spend(self, lock, res, leaf_name="A"):
        """Decode the produced tx and check its signature and control block from scratch."""
        tx = tx_from_hex(res["tx_hex"])
        vin = tx.vin[0]
        prev = tx_from_hex(self.node.txs[f"{vin.prevout.hash:064x}"]).vout[vin.prevout.n]
        sig, script, cb = tx.wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual(script, bytes(lock.leaf(leaf_name).script))
        self.assertTrue(p2mr.verify_control_block(script, cb, lock.program))
        msg = p2mr.leaf_sighash(tx, [prev], 0, lock.leaf(leaf_name))
        pk = bytes.fromhex(lock.data["keys"]["vault" if leaf_name == "A" else "recovery"]["pubkey"])
        self.assertTrue(p2mr.verify_leaf_sig(pk, sig, msg))
        return tx


class TestVault(VaultCase):
    def test_new(self):
        res = at.new(self.ctx, "me")
        lock = common.Lock.load(self.ctx.cfg, "me")
        self.assertTrue(res["address"].startswith("tb1z"))
        self.assertEqual(lock.type, "attest")
        self.assertEqual(lock.key_id("vault"), "me-vault")
        self.assertEqual(lock.key_id("recovery"), "me-vault")
        self.assertEqual(lock.data["params"], {"identity": "me"})
        self.assertEqual(at.leaf_shape(lock.leaf("A").script)[0], "A")
        self.assertEqual(at.leaf_shape(lock.leaf("B").script), ("B", self.ctx.keystore.pubkey("me-vault"), 576))
        self.assertTrue(any("out of band" in n for n in res["next"]))
        with self.assertRaises(common.LockError):
            at.new(self.ctx, "me")
        at.new(self.ctx, "sep", recovery_key="cold", recovery_blocks=10)
        lk = common.Lock.load(self.ctx.cfg, "sep")
        self.assertEqual(lk.key_id("recovery"), "cold")
        self.assertEqual(at.leaf_shape(lk.leaf("B").script)[2], 10)

    def test_attest_dry_run(self):
        ctx = chain_ctx(self.tmp.name, dry_run=True)
        ctx.node = self.node
        ctx.esplora = FakeEsplora(self.node)
        lock = self.make_vault()
        res = at.attest(ctx, "v1", text="hello, world", to=[f"{PAY_ADDR}:5000"])
        tx = self.check_spend(lock, res)
        self.assertEqual(self.node.sent, [])
        self.assertEqual(len(tx.vout), 3)
        self.assertEqual(tx.vout[0].nValue, 5000)
        self.assertEqual(bytes(tx.vout[1].scriptPubKey), lock.spk)     # change back to the same vault
        idx, d = env.from_tx(tx)
        self.assertEqual(idx, 2)                                        # OP_RETURN last
        self.assertEqual(tx.vout[2].nValue, 0)
        self.assertEqual((d["kind"], d["text"], d["chain"]), (1, "hello, world", False))
        self.assertEqual(tx.vin[0].nSequence, common.SEQUENCE_RBF)
        self.assertFalse(os.path.exists(at.record_path(lock)))
        self.assertEqual(lock.data["fundings"], [])  # nothing recorded for an unsent tx

    def test_attest_broadcast_record_and_chain(self):
        lock = self.make_vault()
        r1 = at.attest(self.ctx, "v1", text="first")
        t1 = self.check_spend(lock, r1)
        self.assertEqual(len(t1.vout), 2)   # change, OP_RETURN
        self.assertIn(t1.txid_hex, self.node.txs)
        rec = read_json(at.record_path(lock))
        self.assertEqual(rec["vault"], lock.address)
        self.assertEqual(rec["attestations"][0]["txid"], t1.txid_hex)
        self.assertEqual(rec["attestations"][0]["payload"]["text"], "first")
        lock = common.Lock.load(self.ctx.cfg, "v1")
        self.assertEqual([(f["txid"], f["vout"]) for f in lock.data["fundings"]], [(t1.txid_hex, 0)])

        # The change output funds the next attestation from the same vault (many-time SHRINCS key).
        r2 = at.attest(self.ctx, "v1", doc_sha256="ab" * 32)
        t2 = self.check_spend(lock, r2)
        self.assertEqual((f"{t2.vin[0].prevout.hash:064x}", t2.vin[0].prevout.n), (t1.txid_hex, 0))
        self.assertEqual(env.from_tx(t2)[1]["sha256"], "ab" * 32)
        # ... or an explicit --outpoint
        r3 = at.attest(self.ctx, "v1", raw_hex="0102", outpoint=f"{t2.txid_hex}:0")
        self.check_spend(lock, r3)
        rec = read_json(at.record_path(lock))
        self.assertEqual(len(rec["attestations"]), 3)
        for r in (r1, r2, r3):
            at.verify(self.ctx, tx_from_hex(r["tx_hex"]).txid_hex, expect_vault=lock.address)

    def test_next_vault_kind3(self):
        lock = self.make_vault()
        nxt = self.make_vault("v2", sats=0)
        res = at.attest(self.ctx, "v1", next_vault="v2", to=[f"{PAY_ADDR}:1000"])
        tx = self.check_spend(lock, res)
        _, d = env.from_tx(tx)
        self.assertEqual((d["kind"], d["next_index"], d["chain"]), (3, 1, True))
        self.assertEqual(bytes(tx.vout[1].scriptPubKey), nxt.spk)
        self.assertFalse(any(bytes(o.scriptPubKey) == lock.spk for o in tx.vout))
        nxt = common.Lock.load(self.ctx.cfg, "v2")
        self.assertEqual(nxt.data["fundings"][0]["vout"], 1)
        v = at.verify(self.ctx, tx.txid_hex, expect_vault=lock.address)
        self.assertEqual(v["chain"]["next_vault"], nxt.address)
        self.assertFalse(v["chain"]["same_as_signer"])
        # The next vault can attest at once from that change.
        r2 = at.attest(self.ctx, "v2", text="I am v1's successor")
        self.check_spend(nxt, r2)

    def test_next_vault_kind4_and_text_chain(self):
        lock = self.make_vault()
        nxt = self.make_vault("v2", sats=0)
        res = at.attest(self.ctx, "v1", announce_next=True, next_vault="v2", next_vault_program=True)
        tx = self.check_spend(lock, res)
        d = env.from_tx(tx)[1]
        self.assertEqual((d["kind"], d["body"], d["chain"]), (4, nxt.program, True))
        v = at.verify(self.ctx, tx.txid_hex)
        self.assertEqual(v["chain"]["next_vault"], nxt.address)
        self.assertEqual(v["chain"]["funded_in_this_tx"], [0])

        nxt2 = self.make_vault("v3", sats=0)
        res = at.attest(self.ctx, "v2", text="moving on", next_vault="v3")
        tx = tx_from_hex(res["tx_hex"])
        d = env.from_tx(tx)[1]
        self.assertEqual((d["kind"], d["chain"]), (1, True))
        v = at.verify(self.ctx, tx.txid_hex)
        self.assertEqual((v["chain"]["next_vault"], v["chain"]["next_vault_output"]), (nxt2.address, 0))

    def test_change_to(self):
        lock = self.make_vault()
        # change must stay in a quantum-safe P2MR output: a classical --change-to is refused
        with self.assertRaises(common.LockError):
            at.attest(self.ctx, "v1", text="closing", change_to=PAY_ADDR)
        wallet = common.wallet_lock(self.ctx).address
        res = at.attest(self.ctx, "v1", text="closing", change_to=wallet)
        tx = self.check_spend(lock, res)
        self.assertEqual(at.address_of_spk(bytes(tx.vout[0].scriptPubKey)), wallet)

    def test_attest_argument_errors(self):
        self.make_vault()
        self.make_vault("v2", sats=0)
        bad = [
            dict(),                                                   # no payload
            dict(text="x", to=[PAY_ADDR]),                            # bare --to
            dict(announce_next=True),                                 # nothing to announce
            dict(text="x", next_vault="v2", next_vault_program=True),  # kind 4 is announce-only
            dict(text="x", next_vault="v1"),                          # same vault
            dict(text="x", next_vault="v2", change_to=PAY_ADDR),
            dict(doc_sha256="ab"),
            dict(text="x" * 74),                                      # > 80 B envelope
        ]
        for kw in bad:
            with self.subTest(kw), self.assertRaises((common.LockError, env.EnvelopeError)):
                at.attest(self.ctx, "v1", **kw)
        at.attest(self.ctx, "v1", text="x" * 74, allow_large=True)
        self.assertEqual(len(self.node.sent), 1)

    def test_recover(self):
        lock = self.make_vault(recovery_blocks=3)
        with self.assertRaises(common.LockError):  # 1 confirmation < 3
            at.recover(self.ctx, "v1")
        (key,) = list(self.node.utxos)
        sats, spk, _ = self.node.utxos[key]
        self.node.utxos[key] = (sats, spk, 3)
        res = at.recover(self.ctx, "v1")
        tx = self.check_spend(lock, res, leaf_name="B")
        self.assertEqual(tx.vin[0].nSequence, 3)
        with self.assertRaises(common.LockError) as cm:   # leaf B spend is not an attestation
            at.verify(self.ctx, tx.txid_hex)
        self.assertIn("envelope", str(cm.exception))
        self.assertEqual(cm.exception.result["leaf"], "B")

    def test_wrong_lock_type(self):
        lock = self.make_vault()
        lock.data["type"] = "pwlock"
        lock.save()
        with self.assertRaises(common.LockError):
            at.attest(self.ctx, "v1", text="x")


class TestVerify(VaultCase):
    def setUp(self):
        super().setUp()
        self.lock = self.make_vault()
        res = at.attest(self.ctx, "v1", text="signed statement", to=[f"{PAY_ADDR}:2000"])
        self.tx = tx_from_hex(res["tx_hex"])

    def store(self, tx):
        self.node.txs[tx.txid_hex] = tx.serialize().hex()
        return tx.txid_hex

    def test_valid(self):
        v = at.verify(self.ctx, self.tx.txid_hex, expect_vault=self.lock.address)
        self.assertTrue(v["title"].endswith("VALID"))
        self.assertEqual(v["vault"], self.lock.address)
        self.assertEqual(v["payload"]["text"], "signed statement")
        self.assertEqual(v["signer_pubkey"], self.lock.data["keys"]["vault"]["pubkey"])
        self.assertEqual(v["change_to_same_vault"], [1])
        self.assertTrue(all(c.startswith("ok") for c in v["checks"].values()))
        self.assertEqual(v["chain"], "none")

    def test_explorer_fallback(self):
        hexes = dict(self.node.txs)
        self.node.txs.clear()
        self.ctx.esplora.tx_hex = lambda txid: hexes[txid]
        at.verify(self.ctx, self.tx.txid_hex)

    def test_injected_fetch(self):
        at.verify(self.ctx, self.tx.txid_hex, fetch=self.node.txs.__getitem__)
        with self.assertRaises(common.LockError):   # source returns bytes of a different tx
            at.verify(self.ctx, self.tx.txid_hex, fetch=lambda t: self.node.txs[self.tx.txid_hex]
                      if t != self.tx.txid_hex else next(h for k, h in self.node.txs.items() if k != t))

    def test_wrong_expected_vault(self):
        other = self.make_vault("other", sats=0)
        with self.assertRaises(common.LockError) as cm:
            at.verify(self.ctx, self.tx.txid_hex, expect_vault=other.address)
        self.assertIn("expected_vault", str(cm.exception))

    def test_tampered_payment(self):
        t = CTransaction(self.tx)
        t.vout[0].nValue += 1
        with self.assertRaises(common.LockError) as cm:
            at.verify(self.ctx, self.store(t))
        self.assertIn("signature", str(cm.exception))

    def test_tampered_payload(self):
        t = CTransaction(self.tx)
        t.vout[-1] = common.op_return_output(env.encode(env.KIND_TEXT, b"forged statement"))
        with self.assertRaises(common.LockError) as cm:
            at.verify(self.ctx, self.store(t))
        msg = str(cm.exception)
        self.assertIn("signature", msg)
        self.assertNotIn("envelope:", msg)  # the forged envelope itself parses; only the signature catches it

    def test_moved_op_return(self):
        t = CTransaction(self.tx)
        t.vout = [t.vout[2], t.vout[0], t.vout[1]]
        with self.assertRaises(common.LockError) as cm:
            at.verify(self.ctx, self.store(t))
        self.assertIn("not the last output", str(cm.exception))

    def test_bad_input_index(self):
        with self.assertRaises(common.LockError):
            at.verify(self.ctx, self.tx.txid_hex, input_index=1)


class TestCli(unittest.TestCase):
    def test_parse(self):
        from shrincstx import cli
        p = cli.build_parser()
        a = p.parse_args(["attest", "attest", "v1", "--text", "hi", "--to", f"{PAY_ADDR}:1000", "--next-vault", "v2"])
        self.assertEqual((a.name, a.text, a.to, a.next_vault, a.announce_next), ("v1", "hi", [f"{PAY_ADDR}:1000"],
                                                                                 "v2", False))
        a = p.parse_args(["attest", "verify", "00" * 32, "--expect-vault", "tb1zabc", "--input", "0"])
        self.assertEqual(a.expect_vault, "tb1zabc")
        with self.assertRaises(SystemExit):
            p.parse_args(["attest", "attest", "v1", "--text", "a", "--raw-hex", "00"])

    def test_encode_cmd(self):
        with tmpdir() as d:
            ctx = make_ctx(d)
            out = at.encode_cmd(ctx, text="hi", chain=True)
            self.assertEqual(out["hex"], (b"PQAT\x02\x01\x01hi").hex())
            out = at.encode_cmd(ctx, next_index=1)
            self.assertEqual(out["hex"], (b"PQAT\x02\x03\x00\x01").hex())
            addr = segwit_addr.encode_segwit_address("tb", 2, b"\x44" * 32)
            out = at.encode_cmd(ctx, next_vault=addr)
            self.assertEqual(out["next_vault_address"], addr)


if __name__ == "__main__":
    unittest.main()
