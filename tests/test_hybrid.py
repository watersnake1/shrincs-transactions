"""Hybrid keys (PQC key type 0x07: SHRINCS + P-521 + secp256k1) in the keystore, attest and multisig."""
import json
import os
import sys
import unittest
from io import BytesIO

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import fakes  # noqa: E402
from shrincstx import keystore as ks_mod  # noqa: E402
from shrincstx import p2mr  # noqa: E402
from shrincstx.keystore import Keystore  # noqa: E402
from shrincstx.locks import attest, common, multisig  # noqa: E402
from test_framework.messages import CTxOut, tx_from_hex  # noqa: E402
from test_framework.p2mr import P2MRLeafInfo  # noqa: E402
from test_framework.script import CScript  # noqa: E402

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "p2mr_hybrid_secp256k1_vectors.json")


class TestOfficialVectors(unittest.TestCase):
    """bitcoin-dev's consensus test vectors for 0x07 keys: our sighash and verifier must agree with them."""

    def test_pqc_0x07_vectors(self):
        with open(VECTORS) as f:
            vectors = [v for v in json.load(f)["vectors"] if v["leaf_version"] == p2mr.LEAF_VERSION_PQC]
        self.assertEqual(len(vectors), 4)
        for v in vectors:
            with self.subTest(v["comment"]):
                tx = tx_from_hex(v["unsigned_tx"])
                spent = []
                for p in v["prevouts"]:
                    o = CTxOut()
                    o.deserialize(BytesIO(bytes.fromhex(p)))
                    spent.append(o)
                script, cb = bytes.fromhex(v["leaf_script"]), bytes.fromhex(v["control_block"])
                leaf = P2MRLeafInfo(CScript(script), v["leaf_version"], cb[1:], p2mr.leaf_hash(script))
                msg = p2mr.leaf_sighash(tx, spent, v["input_index"], leaf, key_version=v["key_version"],
                                        hash_type=v["hash_type"])
                self.assertEqual(msg.hex(), v["sighash"])
                self.assertTrue(p2mr.verify_control_block(script, cb, bytes.fromhex(v["merkle_root"])))
                pk, sig = bytes.fromhex(v["pubkey"]), bytes.fromhex(v["signature"])
                self.assertEqual(ks_mod.kind_of_pubkey(pk), ks_mod.KIND_HYBRID)
                self.assertEqual(ks_mod.verify(pk, msg, sig[:-1]), v["error"] is None)


class TestHybridKeystore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = fakes.tmpdir()
        cls.ks = Keystore(os.path.join(cls.tmp.name, "ks.json"))
        cls.pk = cls.ks.new_key("h", kind="hybrid")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_key_layout(self):
        self.assertEqual(len(self.pk), 147)
        self.assertEqual(self.pk[0], 0x07)
        self.assertEqual(self.ks.key_type("h"), 0x07)
        self.assertEqual(self.ks.find_by_pubkey(self.pk), "h")

    def test_sign_verify_and_tamper(self):
        expected = self.ks.expected_sig_size("h")
        msg = b"\x42" * 32
        sig, ctr = self.ks.sign("h", msg)
        self.assertEqual(len(sig) + 1, expected)  # +1: the hash type byte added by sign_leaf
        self.assertEqual(len(sig), 196 + ks_mod.stateful_sig_size(ctr))
        self.assertTrue(ks_mod.verify(self.pk, msg, sig))
        self.assertFalse(ks_mod.verify(self.pk, b"\x43" * 32, sig))
        for i, part in ((0, "secp256k1"), (100, "P-521"), (300, "SHRINCS")):
            bad = bytearray(sig)
            bad[i] ^= 1
            self.assertFalse(ks_mod.verify(self.pk, msg, bytes(bad)), f"tampered {part} part accepted")
        # A plain SHRINCS signature on the same message is not a hybrid signature.
        self.assertFalse(ks_mod.verify(self.pk, msg, sig[196:]))

    def test_stateless_hybrid_fits_stack_limit(self):
        sig, ctr = self.ks.sign("h", b"\x01" * 32, stateless=True)
        self.assertIsNone(ctr)
        self.assertEqual(len(sig) + 1, 196 + ks_mod.STATELESS_SIG_SIZE + 1)
        self.assertLessEqual(len(sig) + 1, 6000)  # 0xc2 stack elements may be up to 6,000 bytes

    def test_key_version_is_key_type(self):
        """A hybrid key signs the sighash with key_version 0x07; the 0x01 sighash must not verify."""
        tree = p2mr.build_tree([("A", CScript([self.pk, 0xac])), ("B", CScript([b"\x01", 0xac]))])
        utxo = common.Utxo("22" * 32, 0, 50_000, bytes(tree.scriptPubKey))
        tx = common.make_tx([utxo], [CTxOut(49_000, CScript(b"\x51\x20" + b"\x05" * 32))], common.SEQUENCE_RBF)
        leaf, spent = tree.leaves["A"], [utxo.as_spent_output()]
        sig, _ = p2mr.sign_leaf(self.ks, "h", tx, spent, 0, leaf)
        self.assertTrue(p2mr.verify_input_sig(self.pk, sig, tx, spent, 0, leaf))
        wrong = p2mr.leaf_sighash(tx, spent, 0, leaf, key_version=0x01)
        self.assertFalse(p2mr.verify_leaf_sig(self.pk, sig, wrong))


class TestHybridLocks(unittest.TestCase):
    def setUp(self):
        self.tmp = fakes.tmpdir()
        self.ctx = fakes.make_ctx(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _fund(self, lock, sats=200_000, txid="aa" * 32, conf=1):
        self.ctx.node.add_utxo(txid, 0, sats, lock.spk, conf)

    def test_attest_hybrid_vault(self):
        res = attest.new(self.ctx, "hv", hybrid=True)
        self.assertIn("hybrid", res["vault_key"])
        lock = common.Lock.load(self.ctx.cfg, "hv")
        self.assertEqual(len(bytes.fromhex(lock.data["keys"]["vault"]["pubkey"])), 147)
        self._fund(lock)
        out = attest.attest(self.ctx, "hv", text="hybrid attestation")
        self.assertIn("hybrid", out["signatures"][0])
        tx = tx_from_hex(out["tx_hex"])
        sig = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        self.assertEqual(len(sig), 196 + ks_mod.stateful_sig_size(0) + 1)
        spent = [p2mr.spent_output(200_000, lock.spk)]
        self.assertTrue(p2mr.verify_input_sig(lock.data and bytes.fromhex(lock.data["keys"]["vault"]["pubkey"]),
                                              sig, tx, spent, 0, lock.leaf("A")))
        # the fee was sized for the hybrid signature: 1 sat/vB exactly
        self.assertEqual(200_000 - sum(o.nValue for o in tx.vout), tx.get_vsize())

    def test_multisig_mixed_hybrid_and_shrincs(self):
        d = self.tmp.name
        keys = {}
        for who, hybrid in (("alice", True), ("bob", False), ("carol", True)):
            ks = Keystore(os.path.join(d, f"cos-{who}.json"))
            r = multisig.keygen(self.ctx, who, ks=ks, hybrid=hybrid)
            keys[who] = (ks, r["public_file"])
        multisig.new(self.ctx, "mh", [keys[w][1] for w in ("alice", "bob", "carol")], 2, holder_hybrid=True)
        lock = common.Lock.load(self.ctx.cfg, "mh")
        self.assertIn("<hybrid:", lock.data["leaves"]["A"]["asm"])
        self._fund(lock, 300_000)
        req = multisig.prepare(self.ctx, "mh")["request"]
        sigs = [multisig.cosign(self.ctx, req, who, ks=keys[who][0], confirm=lambda: "y")["signature_file"]
                for who in ("alice", "bob")]
        out = multisig.finalize(self.ctx, "mh", sigs)
        tx = tx_from_hex(out["tx_hex"])
        spent = [p2mr.spent_output(300_000, lock.spk)]
        info = multisig.analyze_spend(tx, spent, 0)
        self.assertTrue(info["all_signatures_valid"])
        self.assertTrue(info["holder_signed"])
        self.assertEqual(info["cosigners_signed"], [1, 2])
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        # [carol "", bob (SHRINCS), alice (hybrid), holder (hybrid), script, cb]
        self.assertEqual(len(stack[0]), 0)
        self.assertEqual(len(stack[1]), ks_mod.stateful_sig_size(0) + 1)
        self.assertEqual(len(stack[2]), 196 + ks_mod.stateful_sig_size(0) + 1)
        self.assertEqual(len(stack[3]), 196 + ks_mod.stateful_sig_size(0) + 1)
        # paid at least the requested 1 sat/vB even though co-signer sizes were estimated
        self.assertGreaterEqual(300_000 - sum(o.nValue for o in tx.vout), tx.get_vsize())


if __name__ == "__main__":
    unittest.main()
