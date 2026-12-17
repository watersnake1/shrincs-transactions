"""Quantum-safe PSBTs: BIP 174 (version 0) for P2MR spends, so a payment can be laid out in one place
and signed with SHRINCS keys in another (or later), then broadcast.

BIP 174 has no P2MR fields yet, so the P2MR leaf goes in a proprietary field (0xFC, identifier "p2mr"):

    input   PSBT_IN_WITNESS_UTXO (0x01)       the coin: amount and P2MR scriptPubKey
            0xFC "p2mr" 0x00 <control block>  leaf script || leaf version (0xc2)
            PSBT_IN_FINAL_SCRIPTWITNESS (0x08) [signature, leaf script, control block] once signed
    output  0xFC "p2mr" 0x01                  UTF-8 label ("change -> wallet", a lock name, ...)
    global  0xFC "p2mr" 0x02                  JSON: created, wallet, fee rate, note, broadcast txid

Signing recomputes everything that matters instead of trusting the PSBT: the control block must commit
to the coin's own P2MR address, the coin must be unspent at that amount (checked with the node), and
the BIP 341 signature hash commits to every input amount and every output. A leaf of the form
`<key> OP_CHECKSIG` whose key is in the keystore is signed and the input finalized at once. Other
fields are kept as they are, so other tools' data survives a round trip.

  stx psbt create --to ADDR:SATS [--to ...] [--op-return-text T] [--fee-rate R] [-o FILE]
  stx psbt show FILE|BASE64          inputs (whose, unspent?), outputs (whose), fee, what is signed
  stx psbt sign FILE [--broadcast]   sign every input this keystore can, save the PSBT
  stx psbt broadcast FILE            check with testmempoolaccept and broadcast a fully signed PSBT
  stx psbt list                      PSBTs in psbts/
"""
import base64
import datetime
import io
import json
import os
import types

from test_framework import segwit_addr
from test_framework.messages import CTransaction, CTxInWitness, CTxOut, deser_compact_size, deser_string, \
    ser_compact_size, ser_string
from test_framework.script import OP_CHECKSIG, CScript

from . import p2mr, pqwallet, report
from .config import HRP
from .keystore import KIND_HYBRID
from .locks import common
from .locks.common import LockError, Payment

MAGIC = b"psbt\xff"
GLOBAL_UNSIGNED_TX = 0x00
IN_WITNESS_UTXO = 0x01
IN_FINAL_SCRIPTWITNESS = 0x08
PROPRIETARY = 0xFC
PROP_ID = b"p2mr"
SUB_LEAF = 0x00   # input: key data = control block; value = leaf script || leaf version
SUB_LABEL = 0x01  # output: value = UTF-8 label
SUB_META = 0x02   # global: value = JSON metadata
COUNTER_SLACK = 8  # size the fee as if 8 other signatures came first: a stateful signature grows 16 B a counter


class PsbtError(LockError):
    pass


def prop_key(sub, keydata=b""):
    return bytes([PROPRIETARY]) + ser_compact_size(len(PROP_ID)) + PROP_ID + ser_compact_size(sub) + bytes(keydata)


def _prop_parse(key):
    """(subtype, keydata) of a "p2mr" proprietary key, else None."""
    if not key or key[0] != PROPRIETARY:
        return None
    f = io.BytesIO(key[1:])
    try:
        ident = deser_string(f)
        if ident != PROP_ID:
            return None
        sub = deser_compact_size(f)
    except Exception:  # noqa: BLE001  (a malformed foreign field is just not ours)
        return None
    return sub, f.read()


def ser_witness(stack):
    return ser_compact_size(len(stack)) + b"".join(ser_string(bytes(x)) for x in stack)


def deser_witness(b):
    f = io.BytesIO(b)
    return [deser_string(f) for _ in range(deser_compact_size(f))]


def _read_map(f):
    m = {}
    while True:
        klen = deser_compact_size(f)
        if klen == 0:
            return m
        key = f.read(klen)
        if len(key) != klen:
            raise PsbtError("truncated PSBT")
        value = deser_string(f)
        if key in m:
            raise PsbtError(f"duplicate PSBT key {key.hex()}")
        m[key] = value


def _write_map(m):
    return b"".join(ser_compact_size(len(k)) + k + ser_string(v) for k, v in m.items()) + b"\x00"


class Psbt:
    def __init__(self, tx, glob=None, inputs=None, outputs=None):
        self.tx = tx
        self.glob = dict(glob or {})
        self.inputs = [dict(m) for m in (inputs or [{} for _ in tx.vin])]
        self.outputs = [dict(m) for m in (outputs or [{} for _ in tx.vout])]
        self.glob.pop(bytes([GLOBAL_UNSIGNED_TX]), None)  # written from self.tx

    # -- encoding ------------------------------------------------------------
    @classmethod
    def from_bytes(cls, b):
        try:
            return cls._from_bytes(b)
        except PsbtError:
            raise
        except Exception as e:  # noqa: BLE001  (struct/EOF errors from a truncated or garbled PSBT)
            raise PsbtError(f"malformed PSBT: {type(e).__name__}: {e}") from None

    @classmethod
    def _from_bytes(cls, b):
        if not b.startswith(MAGIC):
            raise PsbtError("not a PSBT (no psbt\\xff magic)")
        f = io.BytesIO(b[len(MAGIC):])
        glob = _read_map(f)
        raw = glob.get(bytes([GLOBAL_UNSIGNED_TX]))
        if raw is None:
            raise PsbtError("PSBT has no unsigned transaction (version 2 PSBTs are not supported)")
        tx = CTransaction()
        tx.deserialize(io.BytesIO(raw))
        if any(len(i.scriptSig) for i in tx.vin) or tx.wit.vtxinwit:
            raise PsbtError("the PSBT's transaction must be unsigned")
        inputs = [_read_map(f) for _ in tx.vin]
        outputs = [_read_map(f) for _ in tx.vout]
        return cls(tx, glob, inputs, outputs)

    @classmethod
    def parse(cls, text):
        """base64 (as most wallets exchange PSBTs), hex, or raw bytes."""
        if isinstance(text, bytes) and text.startswith(MAGIC):
            return cls.from_bytes(text)
        t = text.decode() if isinstance(text, bytes) else text
        t = "".join(t.split())
        if t.startswith("70736274ff"):
            return cls.from_bytes(bytes.fromhex(t))
        try:
            return cls.from_bytes(base64.b64decode(t, validate=True))
        except (ValueError, base64.binascii.Error):
            raise PsbtError("not a PSBT: expected base64 or hex") from None

    def serialize(self):
        out = MAGIC + _write_map({bytes([GLOBAL_UNSIGNED_TX]): self.tx.serialize_without_witness(), **self.glob})
        return out + b"".join(_write_map(m) for m in self.inputs) + b"".join(_write_map(m) for m in self.outputs)

    def to_base64(self):
        return base64.b64encode(self.serialize()).decode()

    # -- fields --------------------------------------------------------------
    @property
    def txid(self):
        return self.tx.txid_hex

    def witness_utxo(self, i):
        raw = self.inputs[i].get(bytes([IN_WITNESS_UTXO]))
        if raw is None:
            return None
        o = CTxOut()
        o.deserialize(io.BytesIO(raw))
        return o

    def set_witness_utxo(self, i, txout):
        self.inputs[i][bytes([IN_WITNESS_UTXO])] = txout.serialize()

    def leaves(self, i):
        """[(control block, leaf script, leaf version)] offered for input i."""
        out = []
        for k, v in self.inputs[i].items():
            p = _prop_parse(k)
            if p and p[0] == SUB_LEAF and v:
                out.append((p[1], v[:-1], v[-1]))
        return out

    def add_leaf(self, i, control_block, script, version):
        self.inputs[i][prop_key(SUB_LEAF, control_block)] = bytes(script) + bytes([version])

    def final_witness(self, i):
        raw = self.inputs[i].get(bytes([IN_FINAL_SCRIPTWITNESS]))
        return deser_witness(raw) if raw is not None else None

    def finalize_input(self, i, stack):
        self.inputs[i][bytes([IN_FINAL_SCRIPTWITNESS])] = ser_witness(stack)

    def label(self, n):
        v = self.outputs[n].get(prop_key(SUB_LABEL))
        return v.decode("utf-8", "replace") if v else ""

    @property
    def meta(self):
        v = self.glob.get(prop_key(SUB_META))
        try:
            return json.loads(v) if v else {}
        except ValueError:
            return {}

    def update_meta(self, **kw):
        m = self.meta
        m.update(kw)
        self.glob[prop_key(SUB_META)] = json.dumps(m, sort_keys=True).encode()

    def signed_count(self):
        return sum(1 for i in range(len(self.tx.vin)) if self.final_witness(i) is not None)

    def status(self):
        if self.meta.get("broadcast"):
            return "broadcast"
        n, k = len(self.tx.vin), self.signed_count()
        return "ready to broadcast" if k == n else ("unsigned" if k == 0 else f"signed {k}/{n}")

    def extract(self):
        """The signed transaction; every input must be finalized."""
        missing = [i for i in range(len(self.tx.vin)) if self.final_witness(i) is None]
        if missing:
            raise PsbtError(f"input(s) {', '.join(map(str, missing))} are not signed yet")
        tx = CTransaction(self.tx)
        tx.wit.vtxinwit = []
        for i in range(len(tx.vin)):
            w = CTxInWitness()
            w.scriptWitness.stack = self.final_witness(i)
            tx.wit.vtxinwit.append(w)
        return tx


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
def psbt_dir(cfg):
    """SHRINCSNET_PSBT_DIR, else psbts/ beside the locks directory."""
    return os.environ.get("SHRINCSNET_PSBT_DIR") or os.path.join(os.path.dirname(cfg.locks_dir), "psbts")


def save(cfg, psbt, path=None):
    if path is None:
        d = psbt_dir(cfg)
        os.makedirs(d, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        path = os.path.join(d, f"{stamp}-{psbt.txid[:8]}.psbt")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(psbt.to_base64() + "\n")
    os.replace(tmp, path)
    return path


def load(cfg, arg):
    """(Psbt, path or None) from a file path, a name in psbts/, or the PSBT text itself."""
    for cand in (arg, os.path.join(psbt_dir(cfg), arg), os.path.join(psbt_dir(cfg), arg + ".psbt")):
        if len(cand) < 4096 and os.path.isfile(cand):
            with open(cand, "rb") as f:
                return Psbt.parse(f.read()), os.path.abspath(cand)
    return Psbt.parse(arg), None


def list_files(cfg):
    """[(path, Psbt or error text)] newest first."""
    d = psbt_dir(cfg)
    if not os.path.isdir(d):
        return []
    out = []
    for fn in sorted(os.listdir(d), reverse=True):
        if fn.endswith(".psbt"):
            path = os.path.join(d, fn)
            try:
                with open(path, "rb") as f:
                    out.append((path, Psbt.parse(f.read())))
            except (OSError, LockError, ValueError) as e:
                out.append((path, f"unreadable: {e}"))
    return out


# ---------------------------------------------------------------------------
# Create, describe, sign, broadcast
# ---------------------------------------------------------------------------
def create(ctx, payments, *, trailing=(), fee_rate=1.0, note=""):
    """A PSBT paying `payments` from the P2MR wallet (any of its addresses); change returns to the wallet.
    Nothing is signed and no counter is used."""
    plan = pqwallet.plan_pay(ctx, payments, trailing=trailing, fee_rate=fee_rate, counter_slack=COUNTER_SLACK)
    lock = plan["lock"]
    ps = Psbt(plan["tx"])
    for i, u in enumerate(plan["coins"]):
        ps.set_witness_utxo(i, u.as_spent_output())
        leaf = (u.lock or lock).leaf("A")
        ps.add_leaf(i, p2mr.control_block(leaf), leaf.script, leaf.version)
    for n, lbl in enumerate(plan["labels"]):
        if lbl:
            ps.outputs[n][prop_key(SUB_LABEL)] = lbl.encode()
    ps.update_meta(created=common.now(), creator="shrincstx", wallet=lock.name, fee=plan["fee"],
                   fee_rate=float(fee_rate), note=note)
    return ps, plan


def address_of_spk(spk):
    spk = bytes(spk)
    if spk[:1] == b"\x6a":
        data = spk[2:] if len(spk) > 1 else b""
        try:
            return "OP_RETURN " + repr(data.decode("utf-8"))
        except UnicodeDecodeError:
            return f"OP_RETURN {data.hex()}"
    if len(spk) >= 4 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2:
        a = segwit_addr.encode_segwit_address(HRP, 0 if spk[0] == 0 else spk[0] - 0x50, spk[2:])
        if a:
            return a
    return spk.hex()


def _single_key(script):
    """The typed key of a `<key> OP_CHECKSIG` leaf, else None."""
    try:
        items = list(CScript(bytes(script)).raw_iter())
    except Exception:  # noqa: BLE001
        return None
    if len(items) == 2 and items[0][1] is not None and items[1][0] == OP_CHECKSIG:
        return bytes(items[0][1])
    return None


def _owners(ctx):
    return {bytes(lk.spk): lk for lk in common.all_locks(ctx.cfg)}


def _signer(ctx, ps, i, spent):
    """(control block, script, version, key id) for the leaf of input i this keystore can sign, after
    checking that the leaf commits to the coin's address. None if no offered leaf has one of our keys."""
    program = bytes(spent.scriptPubKey)[2:]
    for cb, script, ver in ps.leaves(i):
        if not common.is_p2mr_spk(spent.scriptPubKey):
            raise PsbtError(f"input {i} is not a P2MR coin")
        if not p2mr.verify_control_block(script, cb, program):
            raise PsbtError(f"input {i}: the offered leaf does not commit to the coin's P2MR address")
        pk = _single_key(script)
        kid = ctx.keystore.find_by_pubkey(pk) if pk else None
        if kid:
            return cb, script, ver, kid
    return None


def describe(ctx, ps, check_node=True):
    """What the PSBT does, with the node's view of each input."""
    owners = _owners(ctx)
    ins, total_in, known = [], 0, True
    for i, vin in enumerate(ps.tx.vin):
        op = f"{vin.prevout.hash:064x}:{vin.prevout.n}"
        u = ps.witness_utxo(i)
        row = {"outpoint": op}
        if u is None:
            known = False
            row.update(sats=None, address="?", owner="?")
        else:
            total_in += u.nValue
            lk = owners.get(bytes(u.scriptPubKey))
            row.update(sats=u.nValue, address=address_of_spk(u.scriptPubKey), owner=lk.name if lk else None)
        if ps.final_witness(i) is not None:
            row["status"] = "signed"
        else:
            try:
                s = _signer(ctx, ps, i, u) if u is not None else None
            except PsbtError as e:
                s, row["problem"] = None, str(e)
            if s:
                kid = s[3]
                nc = ctx.keystore.next_counter(kid)
                row["status"] = f"to sign with {kid} (" + (f"next counter {nc})" if nc is not None and not ctx.stateless
                                                            else "stateless)")
                row["key"] = kid
            else:
                row["status"] = "needs another signer"
        if check_node:
            try:
                out = ctx.node.gettxout(f"{vin.prevout.hash:064x}", vin.prevout.n)
            except Exception as e:  # noqa: BLE001
                out, row["node"] = None, f"node error: {e}"
            if "node" not in row:
                if out is None:
                    row["node"] = "spent or unknown"
                elif u is not None and (common._sats(out["value"]) != u.nValue
                                        or bytes.fromhex(out["scriptPubKey"]["hex"]) != bytes(u.scriptPubKey)):
                    row["node"] = "DOES NOT MATCH the PSBT's amount/script"
                else:
                    row["node"] = f"unspent, {int(out.get('confirmations', 0))} conf"
        ins.append(row)
    outs, total_out = [], 0
    for n, o in enumerate(ps.tx.vout):
        total_out += o.nValue
        lk = owners.get(bytes(o.scriptPubKey))
        outs.append({"n": n, "sats": o.nValue, "address": address_of_spk(o.scriptPubKey),
                     "ours": (f"{lk.name} ({lk.type})" if lk else None), "label": ps.label(n),
                     "p2mr": common.is_p2mr_spk(o.scriptPubKey)})
    fee = total_in - total_out if known else None
    if ps.signed_count() == len(ps.tx.vin):
        vsize, vs_note = ps.extract().get_vsize(), "exact"
    else:
        vsize, vs_note = _estimate_vsize(ctx, ps), "estimated"
    return {"txid": ps.txid, "status": ps.status(), "inputs": ins, "outputs": outs, "fee": fee,
            "vsize": vsize, "vsize_note": vs_note, "meta": ps.meta,
            "fee_rate": (fee / vsize if fee is not None and vsize else None)}


def _estimate_vsize(ctx, ps):
    sizes = []
    for i in range(len(ps.tx.vin)):
        st = ps.final_witness(i)
        if st is not None:
            sizes.append([len(x) for x in st])
            continue
        lv = ps.leaves(i)
        if not lv:
            sizes.append([])
            continue
        cb, script, _ = lv[0]
        pk = _single_key(script)
        kid = ctx.keystore.find_by_pubkey(pk) if pk else None
        sig = ctx.keystore.expected_sig_size(kid, ctx.stateless) if kid else 1 + 548
        sizes.append([sig, len(script), len(cb)])
    return common.vsize_with_witness(ps.tx, sizes)


def lines(d):
    """Human-readable lines for describe()'s result."""
    m = d["meta"]
    out = [f"txid {d['txid']}  ({d['status']})"]
    if m.get("wallet"):
        out.append(f"from wallet {m['wallet']}, created {m.get('created', '?')}" + (f": {m['note']}" if m.get("note") else ""))
    out.append(f"inputs ({len(d['inputs'])}):")
    for r in d["inputs"]:
        sats = f"{r['sats']:,}" if r["sats"] is not None else "?"
        out.append(f"  {r['outpoint'][:16]}…:{r['outpoint'].rsplit(':', 1)[1]}  {sats:>14} sats  "
                   f"{r['owner'] or 'not ours'}  [{r['status']}]" + (f"  node: {r['node']}" if r.get("node") else ""))
        if r.get("problem"):
            out.append(f"    ! {r['problem']}")
    out.append(f"outputs ({len(d['outputs'])}):")
    for o in d["outputs"]:
        who = o["ours"] or ("" if o["address"].startswith("OP_RETURN") else "external")
        pq = "" if o["address"].startswith("OP_RETURN") else ("  P2MR" if o["p2mr"] else "  NOT quantum-safe")
        out.append(f"  #{o['n']} {o['sats']:>14,} sats -> {o['address']}  {who}{pq}")
    if d["fee"] is not None:
        out.append(f"fee {d['fee']:,} sats, {d['vsize']} vB ({d['vsize_note']}), "
                   f"{d['fee_rate']:.2f} sat/vB" if d["fee_rate"] else f"fee {d['fee']:,} sats")
    if m.get("broadcast"):
        out.append(f"broadcast {m['broadcast']} at {m.get('broadcast_at', '?')}")
    return out


def sign(ctx, ps):
    """Sign every input whose leaf key is in the keystore (each uses one SHRINCS counter), after checking
    every input against the node so no counter is spent on a PSBT that cannot confirm."""
    n = len(ps.tx.vin)
    spent = [ps.witness_utxo(i) for i in range(n)]
    if any(u is None for u in spent):
        raise PsbtError("every input needs its witness UTXO (amount and scriptPubKey) to be signed")
    d = describe(ctx, ps, check_node=True)
    for i, r in enumerate(d["inputs"]):
        if not r["node"].startswith("unspent"):
            raise PsbtError(f"input {i} ({r['outpoint']}): {r['node']}; nothing signed")
    if d["fee"] is not None and d["fee"] < 0:
        raise PsbtError("outputs exceed inputs; nothing signed")
    todo = [(i, _signer(ctx, ps, i, spent[i])) for i in range(n) if ps.final_witness(i) is None]
    todo = [(i, s) for i, s in todo if s]
    if not todo:
        raise PsbtError("nothing to sign: every input is signed already or needs a key this keystore lacks")
    ks, signed = ctx.keystore, []
    for i, (cb, script, ver, kid) in todo:
        leaf = types.SimpleNamespace(script=CScript(script), version=ver)
        # BIP 341/342 script-path signature hash (key_version = key type): commits to all amounts and outputs.
        sig, ctr = p2mr.sign_leaf(ks, kid, ps.tx, spent, i, leaf, stateless=ctx.stateless,
                                  note=f"psbt {ps.txid} input {i}", expect_counter=False)
        ps.finalize_input(i, [sig, script, cb])
        signed.append(f"input {i}: " + common.describe_sig(kid, sig, ctr, ks.kind(kid) == KIND_HYBRID))
    ps.update_meta(signed_at=common.now())
    left = n - ps.signed_count()
    return {"title": f"signed {len(signed)} input(s) of PSBT {ps.txid[:16]}…",
            "signatures": signed,
            "status": ps.status() + (f" ({left} input(s) need another signer)" if left else "")}


def broadcast(ctx, ps):
    """Check the fully signed PSBT with testmempoolaccept and broadcast it (not with --dry-run)."""
    tx = ps.extract()
    d = describe(ctx, ps, check_node=False)
    done = common.check_and_broadcast(ctx, tx)
    owners = _owners(ctx)
    if done:
        ps.update_meta(broadcast=tx.txid_hex, broadcast_at=common.now())
        recorded = set()
        for i in range(len(tx.vin)):
            lk = owners.get(bytes(ps.witness_utxo(i).scriptPubKey))
            if lk is not None and lk.path not in recorded:
                recorded.add(lk.path)
                lk.record_spend({"txid": tx.txid_hex, "leaf": "A", "outpoint": "psbt", "broadcast": True,
                                 "at": common.now(), "fee": d["fee"], "signatures": []})
        common.record_outputs(ctx, tx, *common.all_locks(ctx.cfg))  # wallets' change, and every lock it funds
    res = {
        "title": "broadcast the PSBT's transaction" if done else "checked the PSBT's transaction (dry run)",
        "txid": tx.txid_hex,
        "wtxid": tx.wtxid_hex,
        "size": f"{len(tx.serialize())} B, weight {tx.get_weight()} WU, vsize {tx.get_vsize()} vB",
        "fee": f"{d['fee']} sats ({d['fee'] / tx.get_vsize():.2f} sat/vB)" if d["fee"] is not None else "?",
        "outputs": [f"#{o['n']} {o['sats']} sats -> {o['address']}" + (f" ({o['ours']})" if o["ours"] else "")
                    for o in d["outputs"]],
        "node_check": "testmempoolaccept: allowed",
        "broadcast": ("yes, via " + ctx.broadcast_via) if done else "NO (--dry-run)",
        "links": {"tx": ctx.cfg.tx_url(tx.txid_hex)},
    }
    if done:
        res["next"] = [report.confirmation_hint()]
    return res


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _cmd(ctx, a):
    c = a.psbt_cmd
    if c == "create":
        payments = common.parse_to(ctx, a.to)
        if any(p.sats is None for p in payments):
            raise LockError("give every --to an amount (ADDR:SATS); the change returns to the P2MR wallet")
        trailing = [common.op_return_output(a.op_return_text.encode())] if a.op_return_text else []
        ps, plan = create(ctx, payments, trailing=trailing, fee_rate=a.fee_rate, note=a.note or "")
        path = save(ctx.cfg, ps, a.output)
        return {"title": "PSBT created (nothing signed, no counter used)", "file": path,
                "summary": lines(describe(ctx, ps, check_node=False)),
                "psbt": ps.to_base64() if ctx.as_json else f"{len(ps.serialize())} bytes, base64 in the file",
                "next": [f"stx psbt sign {path}", f"stx psbt broadcast {path}"]}
    if c == "list":
        rows = {}
        for path, ps in list_files(ctx.cfg):
            if isinstance(ps, str):
                rows[os.path.basename(path)] = ps
                continue
            total = sum(o.nValue for o in ps.tx.vout)
            rows[os.path.basename(path)] = (f"{ps.status():<20} {len(ps.tx.vin)} in, {len(ps.tx.vout)} out, "
                                            f"{total} sats out, txid {ps.txid[:16]}…")
        return {"title": f"PSBTs in {psbt_dir(ctx.cfg)}", "psbts": rows or "none"}
    ps, path = load(ctx.cfg, a.psbt)
    if c == "show":
        return {"title": f"PSBT {os.path.basename(path) if path else ''}".strip(),
                "summary": lines(describe(ctx, ps)), **({"psbt": ps.to_base64()} if ctx.as_json else {})}
    if c == "sign":
        res = sign(ctx, ps)
        res["file"] = save(ctx.cfg, ps, path)
        if a.broadcast and ps.signed_count() == len(ps.tx.vin):
            b = broadcast(ctx, ps)
            save(ctx.cfg, ps, res["file"])
            res.update({k: v for k, v in b.items() if k != "title"})
            res["title"] += " and " + b["title"]
        return res
    if c == "broadcast":
        res = broadcast(ctx, ps)
        if path:
            save(ctx.cfg, ps, path)
        return res
    raise LockError(c)


def register(sub):
    p = sub.add_parser("psbt", help="quantum-safe PSBTs: create from a P2MR wallet, sign with SHRINCS, broadcast")
    ps = p.add_subparsers(dest="psbt_cmd", required=True)
    c = ps.add_parser("create", help="lay out a payment from the P2MR wallet as an unsigned PSBT")
    c.add_argument("--to", action="append", required=True, metavar="ADDR:SATS")
    c.add_argument("--op-return-text")
    c.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    c.add_argument("--note", help="a note kept in the PSBT")
    c.add_argument("-o", "--output", help="file to write (default psbts/<time>-<txid>.psbt)")
    for name, h in (("show", "what a PSBT spends and pays, and what is signed"),
                    ("sign", "sign every input this keystore holds the key for"),
                    ("broadcast", "check and broadcast a fully signed PSBT")):
        x = ps.add_parser(name, help=h)
        x.add_argument("psbt", help="file, name in psbts/, or the base64 text")
        if name == "sign":
            x.add_argument("--broadcast", action="store_true", help="broadcast once every input is signed")
    ps.add_parser("list", help="PSBTs in psbts/")
    p.set_defaults(func=_cmd)
