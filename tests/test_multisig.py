"""Offline tests of the multisig lock: holder AND 2-of-3 SHRINCS co-signers, each with its own keystore file.

There is no script interpreter offline (FakeNode accepts everything), so run_script() below evaluates the leaf
scripts' few opcodes with BIP 342 semantics and a real signature check, to prove the witness order is right."""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import make_ctx, tmpdir  # noqa: E402

from shrincstx import p2mr  # noqa: E402
from shrincstx.keystore import Keystore  # noqa: E402
from shrincstx.locks import common, multisig  # noqa: E402
from shrincstx.locks.common import LockError  # noqa: E402
from test_framework.messages import tx_from_hex  # noqa: E402
from test_framework.script import (  # noqa: E402
    OP_1, OP_16, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_DROP, OP_NUMEQUAL,
    CScript,
)

RECOVERY = 10
_n = [0]


def read_json(path):
    with open(path) as f:
        return json.load(f)


def write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


# ---------------------------------------------------------------------------
# A tiny tapscript evaluator for exactly the opcodes these leaves use.
# ---------------------------------------------------------------------------
class ScriptFail(Exception):
    pass


def _num(b):
    if len(b) > 4:
        raise ScriptFail("number too long")
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        v = -(v & ~(0x80 << 8 * (len(b) - 1)))
    return v


def _enc(n):
    return b"" if n == 0 else n.to_bytes((n.bit_length() + 8) // 8, "little")


def run_script(script, items, sig_ok, sequence=0xffffffff):
    """True on success; False if the script ends with a false value; raises ScriptFail on failure.

    BIP 342: an empty signature makes CHECKSIG/CHECKSIGADD push 0 / add nothing; a non-empty invalid one fails;
    CHECKSIGADD pops the key (top), the count (second) and the signature (third); the end needs a clean stack."""
    st = list(items)

    def pop():
        if not st:
            raise ScriptFail("stack underflow")
        return st.pop()

    for op, data, _ in CScript(bytes(script)).raw_iter():
        if data is not None:
            st.append(bytes(data))
        elif OP_1 <= op <= OP_16:
            st.append(bytes([op - OP_1 + 1]))
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            pk, sig = pop(), pop()
            if sig and not sig_ok(pk, sig):
                raise ScriptFail("invalid non-empty signature")
            if op == OP_CHECKSIGVERIFY:
                if not sig:
                    raise ScriptFail("CHECKSIGVERIFY with empty signature")
            else:
                st.append(b"\x01" if sig else b"")
        elif op == OP_CHECKSIGADD:
            pk, n, sig = pop(), _num(pop()), pop()
            if sig and not sig_ok(pk, sig):
                raise ScriptFail("invalid non-empty signature")
            st.append(_enc(n + (1 if sig else 0)))
        elif op == OP_NUMEQUAL:
            b, a = _num(pop()), _num(pop())
            st.append(b"\x01" if a == b else b"")
        elif op == OP_CHECKSEQUENCEVERIFY:
            if not st:
                raise ScriptFail("stack underflow")
            if sequence & (1 << 31) or sequence < _num(st[-1]):  # simplified BIP 68/112, block-based
                raise ScriptFail("relative lock not satisfied")
        elif op == OP_DROP:
            pop()
        else:
            raise ScriptFail(f"unexpected opcode {op}")
    if len(st) != 1:
        raise ScriptFail(f"not a clean stack ({len(st)} items)")
    return any(st[0])


class Env:
    """Shared by every test (keygen costs ~0.75 s a key): a fake node, the holder's keystore and one keystore
    file per co-signer, and the lock "vault": holder AND 2 of (alice, bob, carol), recovery after 10 blocks."""
    dir = None


def setUpModule():
    Env.dir = tmpdir()
    Env.ctx = make_ctx(Env.dir.name)
    keys = os.path.join(Env.dir.name, "keys")
    Env.ks, Env.pubfiles = {}, {}
    for who in ("alice", "bob", "carol", "mallory"):
        ks = Keystore(os.path.join(keys, f"cosigner-{who}.json"))  # one keystore per party
        Env.ks[who], Env.pubfiles[who] = ks, multisig.keygen(Env.ctx, who, ks)["public_file"]
    bob_hex = read_json(Env.pubfiles["bob"])["pubkey"]  # bob by hex, the others by public file
    r = multisig.new(Env.ctx, "vault", [Env.pubfiles["alice"], bob_hex, Env.pubfiles["carol"]], 2,
                     recovery_blocks=RECOVERY)
    Env.lock = common.Lock.load(Env.ctx.cfg, "vault")
    Env.cosign_file = r["cosign_file"].split(" ")[0]
    Env.holder_pk = Env.ctx.keystore.pubkey("vault-holder")
    Env.cos = [Env.ks[w].pubkey(w) for w in ("alice", "bob", "carol")]


def tearDownModule():
    Env.dir.cleanup()


class MultisigBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for k in ("ctx", "ks", "pubfiles", "lock", "cosign_file", "holder_pk", "cos"):
            setattr(cls, k, getattr(Env, k))
        cls._dir = Env.dir

    def path(self, name):
        return os.path.join(self._dir.name, name)

    def fund(self, sats=200_000, conf=1):
        _n[0] += 1
        txid = f"{_n[0]:02x}" * 32
        self.ctx.node.add_utxo(txid, 0, sats, self.lock.spk, conf)
        return f"{txid}:0"

    def prepare(self, tag, outpoint, **kw):
        return multisig.prepare(self.ctx, "vault", outpoint=outpoint, out=self.path(f"{tag}.request.json"), **kw)

    def cosign(self, tag, who, **kw):
        return multisig.cosign(self.ctx, self.path(f"{tag}.request.json"), who, ks=self.ks[who], yes=True,
                               out=self.path(f"{tag}.{who}.sig.json"), **kw)

    def finalize(self, tag, sig_tags):
        return multisig.finalize(self.ctx, "vault", [self.path(f"{t}.sig.json") for t in sig_tags],
                                 self.path(f"{tag}.request.json"))

    def sig_of(self, tag, who):
        return bytes.fromhex(read_json(self.path(f"{tag}.{who}.sig.json"))["signature"])

    def last_tx(self):
        return tx_from_hex(self.ctx.node.sent[-1])

    def oracle(self, tx, sats, leaf_name):
        msg = p2mr.leaf_sighash(tx, [p2mr.spent_output(sats, self.lock.spk)], 0, self.lock.leaf(leaf_name))
        return msg, (lambda pk, sig: p2mr.verify_leaf_sig(pk, sig, msg))


class TestScripts(unittest.TestCase):
    def test_parse_roundtrip(self):
        keys = [bytes([1]) + bytes([i]) * 48 for i in range(1, 17)]
        h = bytes([1]) + b"\xee" * 48
        for n, k in ((1, 1), (2, 1), (3, 2), (16, 16), (16, 9)):
            a = multisig.parse_leaf(multisig.leaf_a(h, keys[:n], k))
            self.assertEqual((a["kind"], a["holder"], a["cosigners"], a["threshold"]), ("A", h, keys[:n], k))
            for csv in (1, 16, 17, 576, 0xffff):
                b = multisig.parse_leaf(multisig.leaf_b(csv, keys[:n], k))
                self.assertEqual((b["kind"], b["csv"], b["cosigners"], b["threshold"]), ("B", csv, keys[:n], k))
        self.assertIsNone(multisig.parse_leaf(CScript([h, OP_CHECKSIG])))
        self.assertIsNone(multisig.parse_leaf(b"\xff\x00garbage"))
        self.assertIsNone(multisig.parse_leaf(CScript([h, OP_CHECKSIGVERIFY, keys[0], OP_CHECKSIG, 2, OP_NUMEQUAL])))

    def test_asm(self):
        h = bytes([1]) + b"\xee" * 48
        keys = [bytes([1]) + bytes([i]) * 48 for i in (1, 2, 3)]
        asm = p2mr.disasm(multisig.leaf_a(h, keys, 2))
        self.assertEqual(asm.split()[1:4], ["OP_CHECKSIGVERIFY", f"<shrincs:{'01' * 8}…>", "OP_CHECKSIG"])
        self.assertTrue(asm.endswith("OP_CHECKSIGADD OP_2 OP_NUMEQUAL"))
        self.assertTrue(p2mr.disasm(multisig.leaf_b(576, keys, 2)).startswith("576 OP_CHECKSEQUENCEVERIFY OP_DROP"))


class TestNew(MultisigBase):
    def test_lock_layout(self):
        d = self.lock.data
        self.assertEqual(d["type"], "multisig")
        self.assertEqual(d["params"], {"threshold": 2, "cosigners": [c.hex() for c in self.cos], "recovery": "cosigners"})
        self.assertEqual(d["keys"]["cosigner1"]["id"], "alice")
        self.assertIsNone(d["keys"]["cosigner2"]["id"])  # given as hex
        self.assertEqual(d["keys"]["holder"]["id"], "vault-holder")
        a = multisig.parse_leaf(self.lock.leaf("A").script)
        b = multisig.parse_leaf(self.lock.leaf("B").script)
        self.assertEqual((a["holder"], a["cosigners"], a["threshold"]), (self.holder_pk, self.cos, 2))
        self.assertEqual((b["csv"], b["cosigners"], b["threshold"]), (RECOVERY, self.cos, 2))
        self.assertNotIn(self.holder_pk, bytes(self.lock.leaf("B").script))  # holder has no say in recovery
        self.assertTrue(self.lock.address.startswith("tb1z"))
        doc = read_json(self.cosign_file)
        self.assertEqual((doc["address"], doc["threshold"]), (self.lock.address, 2))

    def test_bad_parameters(self):
        c = self.pubfiles
        for args, k in (([c["alice"]], 0), ([c["alice"], c["bob"]], 3), ([c["alice"], c["alice"]], 1),
                        ([bytes([1]).hex() + "00" * 47], 1), ([bytes([2]).hex() + "00" * 48], 1)):
            with self.assertRaises(LockError):
                multisig.new(self.ctx, f"bad{k}{len(args)}", args, k)
        many = [(bytes([1]) + bytes([i]) * 48).hex() for i in range(17)]
        with self.assertRaises(LockError):
            multisig.new(self.ctx, "toomany", many, 2)
        with self.assertRaises(LockError):  # holder key as a co-signer
            multisig.new(self.ctx, "dup", [self.holder_pk.hex()], 1, holder_key="vault-holder")

    def test_join(self):
        with tmpdir() as other:
            ctx2 = make_ctx(other)
            r = multisig.join(ctx2, self.cosign_file, "carol", self.ks["carol"])
            self.assertEqual(r["you_are"], "co-signer 3")
            copy = common.Lock.load(ctx2.cfg, "vault")
            self.assertEqual(copy.address, self.lock.address)
            with self.assertRaises(LockError):
                multisig.join(ctx2, self.cosign_file, "mallory", self.ks["mallory"])
            doc = read_json(self.cosign_file)
            doc["threshold"] = 1
            bad = os.path.join(other, "bad.cosign.json")
            write_json(bad, doc)
            with self.assertRaises(LockError):
                multisig.join(ctx2, bad)


class TestFlow(MultisigBase):
    def test_two_of_three_end_to_end(self):
        op = self.fund(300_000)
        r = self.prepare("e2e", op, fee_rate=2)
        req = read_json(r["request"])
        self.assertNotIn("sighash", req)
        self.assertEqual((req["leaf"], req["threshold"]), ("A", 2))
        self.cosign("e2e", "alice", cosign_info=self.cosign_file)
        self.cosign("e2e", "carol")
        res = self.finalize("e2e", ["e2e.alice", "e2e.carol"])
        self.assertEqual(res["cosigners_signed"], [1, 3])
        tx = self.last_tx()
        self.assertEqual(tx.txid_hex, req["txid"])  # the witness does not change the txid co-signers signed
        st = [bytes(x) for x in tx.wit.vtxinwit[0].scriptWitness.stack]
        # [sig_c3, sig_c2, sig_c1, holder, script, control block]: bob did not sign
        self.assertEqual(len(st), 6)
        self.assertEqual(st[0], self.sig_of("e2e", "carol"))
        self.assertEqual(st[1], b"")
        self.assertEqual(st[2], self.sig_of("e2e", "alice"))
        self.assertEqual(st[4], bytes(self.lock.leaf("A").script))
        self.assertTrue(p2mr.verify_control_block(st[4], st[5], self.lock.program))
        msg, ok = self.oracle(tx, 300_000, "A")
        for pk, sig in ((self.cos[2], st[0]), (self.cos[0], st[2]), (self.holder_pk, st[3])):
            self.assertTrue(p2mr.verify_leaf_sig(pk, sig, msg))
        self.assertTrue(run_script(st[4], st[:4], ok))
        # Wrong orders fail: reversed co-signers puts a signature under the wrong key.
        with self.assertRaises(ScriptFail):
            run_script(st[4], [st[2], st[1], st[0], st[3]], ok)
        with self.assertRaises(ScriptFail):  # holder signature not on top
            run_script(st[4], [st[3], st[1], st[2], st[0]], ok)
        # The holder alone, or with one co-signer, ends false.
        self.assertFalse(run_script(st[4], [b"", b"", b"", st[3]], ok))
        self.assertFalse(run_script(st[4], [b"", b"", st[2], st[3]], ok))
        with self.assertRaises(ScriptFail):  # co-signers without the holder cannot use leaf A
            run_script(st[4], [st[0], st[1], st[2], b""], ok)
        a = multisig.analyze_spend(tx, [p2mr.spent_output(300_000, self.lock.spk)])
        self.assertEqual((a["leaf"], a["cosigners_signed"], a["holder_signed"], a["all_signatures_valid"],
                          a["count_matches_threshold"], a["control_block_ok"]), ("A", [1, 3], True, True, True, True))
        # Fee: sized for max stateful co-signer signatures, so the real rate is at least the requested 2 sat/vB.
        fee = 300_000 - sum(o.nValue for o in tx.vout)
        self.assertGreaterEqual(fee / tx.get_vsize(), 2)
        spends = common.Lock.load(self.ctx.cfg, "vault").data["spends"]
        self.assertIn((tx.txid_hex, "A", True), [(x["txid"], x["leaf"], x["broadcast"]) for x in spends])

    def test_more_than_k_uses_exactly_k(self):
        op = self.fund()
        self.prepare("three", op)
        for who in ("alice", "bob", "carol"):
            self.cosign("three", who)
        res = self.finalize("three", ["three.carol", "three.bob", "three.alice"])
        self.assertEqual(res["cosigners_signed"], [1, 2])
        self.assertTrue(res["warnings"][0].startswith("3 signatures given"))
        tx = self.last_tx()
        st = [bytes(x) for x in tx.wit.vtxinwit[0].scriptWitness.stack]
        self.assertEqual(st[0], b"")
        _, ok = self.oracle(tx, 200_000, "A")
        self.assertTrue(run_script(st[4], st[:4], ok))
        # all three would make the count 3 != 2: false
        self.assertFalse(run_script(st[4], [self.sig_of("three", "carol"), st[1], st[2], st[3]], ok))

    def test_one_signature_refused(self):
        op = self.fund()
        self.prepare("one", op)
        self.cosign("one", "bob")
        sent = len(self.ctx.node.sent)
        holder_ctr = self.ctx.keystore.next_counter("vault-holder")
        with self.assertRaisesRegex(LockError, "needs 2 of 3"):
            self.finalize("one", ["one.bob"])
        # the same co-signer twice still counts once
        with self.assertRaisesRegex(LockError, "needs 2 of 3"):
            self.finalize("one", ["one.bob", "one.bob"])
        self.assertEqual(len(self.ctx.node.sent), sent)
        self.assertEqual(self.ctx.keystore.next_counter("vault-holder"), holder_ctr)  # holder did not sign

    def test_stale_signature_refused(self):
        op = self.fund()
        self.prepare("old", op, fee=3000)
        self.cosign("old", "alice")
        self.prepare("cur", op, fee=4000)  # a new request: a different transaction
        self.cosign("cur", "bob")
        with self.assertRaisesRegex(LockError, "stale"):
            self.finalize("cur", ["old.alice", "cur.bob"])

    def test_forged_signature_refused(self):
        op = self.fund()
        self.prepare("forge", op)
        self.cosign("forge", "alice")
        self.cosign("forge", "bob")
        d = read_json(self.path("forge.bob.sig.json"))
        d["pubkey"] = self.cos[2].hex()  # bob's signature claimed as carol's
        write_json(self.path("forge.carol.sig.json"), d)
        with self.assertRaisesRegex(LockError, "does not verify"):
            self.finalize("forge", ["forge.alice", "forge.carol"])
        d["pubkey"] = self.ks["mallory"].pubkey("mallory").hex()
        write_json(self.path("forge.mallory.sig.json"), d)
        with self.assertRaisesRegex(LockError, "not a co-signer"):
            self.finalize("forge", ["forge.alice", "forge.mallory"])


class TestCosign(MultisigBase):
    def counters(self, who):
        ks = self.ks[who]
        return ks.next_counter(who), len(ks.entry(who)["used"])

    def test_non_member_refused(self):
        op = self.fund()
        self.prepare("nm", op)
        before = self.counters("mallory")
        with self.assertRaisesRegex(LockError, "not one of this leaf's co-signer keys"):
            self.cosign("nm", "mallory")
        self.assertEqual(self.counters("mallory"), before)

    def test_policy_refusal_before_signing(self):
        op = self.fund()
        self.prepare("pol", op, fee=5000, op_return_text="hello")
        pol = self.path("pol.policy.json")
        before = self.counters("alice")
        for rules, why in (({"max_fee": 4999}, "fee of 5,000"), ({"allow_op_return": False}, "OP_RETURN"),
                           ({"allowed_addresses": ["tb1qnothere"]}, "not an allowed address"),
                           ({"max_output_sats": 1000}, "over 1,000"), ({"max_total_sats": 1000}, "paid in all"),
                           ({"max_fee_rate": 0.5}, "sat/vB"), ({"max_fees": 1}, "unknown policy rule")):
            write_json(pol, rules)
            with self.assertRaisesRegex(LockError, why):
                self.cosign("pol", "alice", policy=pol)
        self.assertEqual(self.counters("alice"), before)  # no counter used by any refusal
        tx = tx_from_hex(read_json(self.path("pol.request.json"))["unsigned_tx"])
        ok = {"max_fee": 5000, "allow_op_return": True, "max_fee_rate": 50,
              "allowed_addresses": [multisig.spk_text(o.scriptPubKey) for o in tx.vout if o.nValue]}
        write_json(pol, ok)
        r = self.cosign("pol", "alice", policy=pol)
        self.assertEqual(r["policy"], "every rule holds")
        self.assertEqual(self.counters("alice")[0], before[0] + 1)

    def test_interactive_no_does_not_sign(self):
        op = self.fund()
        self.prepare("ask", op)
        before = self.counters("bob")
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            with self.assertRaisesRegex(LockError, "not signed"):
                multisig.cosign(self.ctx, self.path("ask.request.json"), "bob", ks=self.ks["bob"],
                                confirm=lambda: "n")
        self.assertIn("co-signer 2 of 3", shown.getvalue())
        self.assertEqual(self.counters("bob"), before)
        with contextlib.redirect_stdout(io.StringIO()):
            r = multisig.cosign(self.ctx, self.path("ask.request.json"), "bob", ks=self.ks["bob"],
                                confirm=lambda: "y", out=self.path("ask.bob.sig.json"))
        self.assertIn("signature_file", r)

    def test_tampered_requests_refused(self):
        op = self.fund(150_000)
        self.prepare("tamp", op)
        base = read_json(self.path("tamp.request.json"))
        before = self.counters("carol")

        def attempt(change, why):
            d = json.loads(json.dumps(base))
            change(d)
            write_json(self.path("tamp2.request.json"), d)
            with self.assertRaisesRegex(LockError, why):
                self.cosign("tamp2", "carol")

        other = multisig.leaf_a(self.holder_pk, [self.cos[2]], 1)  # a leaf not in the lock's tree
        attempt(lambda d: d.update(leaf_script=bytes(other).hex()), "Merkle root")
        attempt(lambda d: d["spent_outputs"][0].update(amount=1_150_000), "differs from the request")
        attempt(lambda d: d.update(txid="00" * 32), "txid")
        attempt(lambda d: d.update(address=common.Lock.load(self.ctx.cfg, "vault").address[:-4] + "qqqq"), "names")
        attempt(lambda d: d["spent_outputs"][0].update(txid="ab" * 32), "outpoint")
        self.assertEqual(self.counters("carol"), before)
        # a request for a coin that is gone
        del self.ctx.node.utxos[(op.split(":")[0], 0)]
        with self.assertRaisesRegex(LockError, "already spent"):
            self.cosign("tamp", "carol")


class TestRecovery(MultisigBase):
    def test_leaf_b_after_delay(self):
        op = self.fund(100_000, conf=RECOVERY - 1)
        r = self.prepare("rec", op, recovery=True)
        self.assertTrue(r["warnings"])  # not mature yet: co-signers may still sign ahead
        holder_ctr = self.ctx.keystore.next_counter("vault-holder")
        self.cosign("rec", "bob")
        self.cosign("rec", "alice")
        with self.assertRaisesRegex(LockError, f"unlocks after {RECOVERY} confirmations"):
            self.finalize("rec", ["rec.alice", "rec.bob"])
        txid = op.split(":")[0]
        self.ctx.node.add_utxo(txid, 0, 100_000, self.lock.spk, RECOVERY)
        res = self.finalize("rec", ["rec.alice", "rec.bob"])
        self.assertEqual(res["cosigners_signed"], [1, 2])
        self.assertEqual(self.ctx.keystore.next_counter("vault-holder"), holder_ctr)  # holder never signs leaf B
        tx = self.last_tx()
        self.assertEqual(tx.vin[0].nSequence, RECOVERY)
        st = [bytes(x) for x in tx.wit.vtxinwit[0].scriptWitness.stack]
        self.assertEqual(len(st), 5)  # [sig_c3="", sig_c2, sig_c1, script, cb]
        self.assertEqual(st[:3], [b"", self.sig_of("rec", "bob"), self.sig_of("rec", "alice")])
        self.assertEqual(st[3], bytes(self.lock.leaf("B").script))
        self.assertTrue(p2mr.verify_control_block(st[3], st[4], self.lock.program))
        _, ok = self.oracle(tx, 100_000, "B")
        self.assertTrue(run_script(st[3], st[:3], ok, sequence=RECOVERY))
        with self.assertRaises(ScriptFail):
            run_script(st[3], st[:3], ok, sequence=RECOVERY - 1)
        self.assertFalse(run_script(st[3], [b"", b"", st[2]], ok, sequence=RECOVERY))  # one co-signer
        a = multisig.analyze_spend(tx, [p2mr.spent_output(100_000, self.lock.spk)])
        self.assertEqual((a["leaf"], a["cosigners_signed"], a["sequence_ok"], a["all_signatures_valid"]),
                         ("B", [1, 2], True, True))

    def test_cosigner_checks_leaf_b_sequence(self):
        op = self.fund(100_000, conf=RECOVERY)
        self.prepare("seq", op, recovery=True)
        d = read_json(self.path("seq.request.json"))
        tx = tx_from_hex(d["unsigned_tx"])
        tx.vin[0].nSequence = common.SEQUENCE_RBF
        d.update(unsigned_tx=tx.serialize().hex(), txid=tx.txid_hex)
        write_json(self.path("seq2.request.json"), d)
        with self.assertRaisesRegex(LockError, "nSequence"):
            self.cosign("seq2", "alice")


if __name__ == "__main__":
    unittest.main()
