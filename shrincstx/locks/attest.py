"""PQAT attestations from a reusable SHRINCS vault: "whoever controls vault V wrote this payload".

Vault (lock type "attest"), two 0xc2 leaves:
  A  <vault_pk> OP_CHECKSIG                                   witness [sig]
  B  <csv> OP_CHECKSEQUENCEVERIFY OP_DROP <recovery_pk> OP_CHECKSIG   witness [sig], nSequence = csv

An attestation spends the vault through leaf A to: payments, then change, then exactly one OP_RETURN
carrying a PQAT v2 envelope (shrincstx.envelope). Readers learn the vault's address out of band.

PQSB vaults were one-time signers, so every attestation had to move the change to a fresh vault.
SHRINCS is a many-time signature scheme, so by default the change returns to the same address and
the identity stays put; --next-vault rotates it to another attest lock and says so in the envelope.
"""
import json
import os
from collections import namedtuple

from test_framework import segwit_addr
from test_framework.messages import tx_from_hex
from test_framework.script import OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_DROP, CScript

from .. import p2mr
from ..config import HRP
from .. import envelope as env
from ..keystore import kind_of_pubkey
from ..esplora import EsploraError
from ..keystore import atomic_write_json
from ..node import NodeError
from . import common
from .common import Lock, LockError, Payment

LOCK_TYPE = "attest"
SHRINCS_PK_SIZE = 49

# Same fields as test_framework.p2mr.P2MRLeafInfo; p2mr.leaf_sighash only reads .script and .version.
LeafInfo = namedtuple("LeafInfo", "script,version,merklebranch,leaf_hash")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _load_vault(ctx, name):
    lock = Lock.load(ctx.cfg, name)
    if lock.type != LOCK_TYPE:
        raise LockError(f"{lock.name} is a {lock.type} lock, not an attest vault")
    return lock


def record_path(lock):
    """Public record of a vault's attestations, next to its lock file."""
    return os.path.splitext(lock.path)[0] + ".attest.json"


def address_of_program(program):
    return segwit_addr.encode_segwit_address(HRP, 2, bytes(program))


def address_of_spk(spk):
    """tb1… address of a witness-program scriptPubKey, else None."""
    spk = bytes(spk)
    if len(spk) >= 4 and spk[1] == len(spk) - 2 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60):
        ver = 0 if spk[0] == 0 else spk[0] - 0x50
        return segwit_addr.encode_segwit_address(HRP, ver, spk[2:])
    return None


def _describe_output(i, o):
    spk = bytes(o.scriptPubKey)
    if spk[:1] == b"\x6a":
        return {"n": i, "sats": o.nValue, "type": "OP_RETURN", "data": (env.op_return_data(spk) or b"").hex()}
    return {"n": i, "sats": o.nValue, "address": address_of_spk(spk) or spk.hex()}


def payload_from(*, text=None, doc=None, doc_sha256=None, raw_hex=None):
    """(kind, body) from the payload flags, or None if none was given."""
    if text is not None:
        return env.KIND_TEXT, text.encode("utf-8")
    if doc is not None:
        return env.KIND_DOC_SHA256, env.sha256_file(doc)
    if doc_sha256 is not None:
        try:
            body = bytes.fromhex(doc_sha256)
        except ValueError:
            raise LockError("--doc-sha256: not hex") from None
        if len(body) != 32:
            raise LockError("--doc-sha256: needs 64 hex digits (32 bytes)")
        return env.KIND_DOC_SHA256, body
    if raw_hex is not None:
        try:
            return env.KIND_RAW, bytes.fromhex(raw_hex)
        except ValueError:
            raise LockError("--raw-hex: not hex") from None
    return None


def _next_target(ctx, spec):
    """--next-vault LOCK (an attest lock name/file) or a tb1z address -> (program, address, lock or None)."""
    if spec.startswith(f"{HRP}1z"):
        program = p2mr.program_of_address(spec)
        return program, spec, None
    lock = _load_vault(ctx, spec)
    return lock.program, lock.address, lock


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def new(ctx, name, *, vault_key=None, recovery_key=None, recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS,
        hybrid=False):
    if os.path.exists(Lock.path_for(ctx.cfg, name)):  # before making keys, so a typo leaves nothing behind
        raise LockError(f"lock file exists: {Lock.path_for(ctx.cfg, name)}")
    ks = ctx.keystore
    vault_key = vault_key or f"{name}-vault"
    recovery_key = recovery_key or vault_key
    kind = "hybrid" if hybrid else "shrincs"  # hybrid: key type 0x07, SHRINCS + P-521 + secp256k1
    vault_pk = common.ensure_key(ks, vault_key, kind)
    recovery_pk = common.ensure_key(ks, recovery_key, kind)
    leaves = [
        ("A", CScript([vault_pk, OP_CHECKSIG]), "vault key signs attestations"),
        ("B", common.recovery_leaf(recovery_blocks, [recovery_pk, OP_CHECKSIG]),
         f"recovery key after {recovery_blocks} blocks"),
    ]
    lock = Lock.create(ctx.cfg, name, LOCK_TYPE, leaves,
                       keys={"vault": common.key_record(ks, vault_key),
                             "recovery": common.key_record(ks, recovery_key)},
                       params={"identity": name}, recovery_blocks=recovery_blocks)
    return {
        "title": f"new attest vault {lock.name}",
        "address": lock.address,
        "lock_file": lock.path,
        "vault_key": f"{vault_key} ({common.describe_key(vault_pk)})",
        "recovery_key": f"{recovery_key} ({common.describe_key(recovery_pk)})"
                        + (" (same as the vault key)" if recovery_key == vault_key else ""),
        "leaves": {n: f"{v['role']}: {v['asm']}" for n, v in lock.data["leaves"].items()},
        "links": {"lock_address": ctx.cfg.address_url(lock.address)},
        "next": ["publish this address out of band as your identity",
                 f"fund it: stx fund {lock.name} --sats 100000",
                 f"then: stx attest attest {lock.name} --text \"...\""],
    }


def attest(ctx, name, *, text=None, doc=None, doc_sha256=None, raw_hex=None, announce_next=False, to=(),
           next_vault=None, next_vault_program=False, change_to=None, fee_rate=1.0, fee=None, outpoint=None,
           allow_large=False):
    """Spend the vault through leaf A to [payments..., change, OP_RETURN(PQAT)] and record it publicly."""
    lock = _load_vault(ctx, name)
    if next_vault and change_to:
        raise LockError("--next-vault and --change-to are exclusive")
    payments = common.parse_to(ctx, to)
    if any(p.sats is None for p in payments):
        # The change output always takes the remainder; a bare --to would displace it.
        raise LockError("attest needs --to ADDR:SATS (the change takes the remainder; use --change-to to empty the vault)")

    # Change: back to this vault (default), to a next vault (identity rotates), or elsewhere.
    next_info = None
    if next_vault:
        program, next_addr, next_lock = _next_target(ctx, next_vault)
        if program == lock.program:
            raise LockError("--next-vault names this same vault; omit it (change returns here by default)")
        sweep = Payment(p2mr.spk_of_program(program), None, f"{next_addr} (next vault)")
        next_info = {"address": next_addr, "program": program.hex(), "lock": next_lock.name if next_lock else None}
    elif change_to:
        spk = ctx.node.address_spk(change_to)
        common.require_p2mr(spk, "--change-to")  # change we keep custody of stays quantum-safe
        sweep = Payment(spk, None, f"{change_to} (change)")
    else:
        # A SHRINCS vault can sign many times, so its change can come straight back: same identity.
        sweep = Payment(lock.spk, None, f"{lock.address} (vault change)")
    change_index = len(payments)  # build_outputs: payments, then change, then the trailing OP_RETURN

    payload = payload_from(text=text, doc=doc, doc_sha256=doc_sha256, raw_hex=raw_hex)
    if announce_next and payload:
        raise LockError("--announce-next is a payload of its own; drop the other payload flag")
    if next_vault_program and payload:
        raise LockError("--next-vault-program picks the announce-only kind 4; it cannot go with another payload")
    if payload is None:
        if not next_vault:
            raise LockError("give a payload: --text, --doc, --doc-sha256, --raw-hex, or --announce-next with --next-vault")
        # Announce-only: name the next vault by output index (kind 3) or by its P2MR program (kind 4).
        if next_vault_program:
            payload = (env.KIND_NEXT_PROGRAM, bytes.fromhex(next_info["program"]))
        else:
            payload = (env.KIND_NEXT_INDEX, bytes([change_index]))
    if announce_next and not next_vault:
        raise LockError("--announce-next needs --next-vault")
    flags = env.FLAG_CHAIN if next_vault else 0
    data = env.encode(*payload, flags, allow_large=allow_large)
    decoded = env.decode(data)

    # The OP_RETURN goes last. Leaf A's signature uses SIGHASH_ALL (mandatory in 0xc2 leaves), so the
    # BIP 341 sighash commits to every output: the envelope cannot be changed or moved without the vault key.
    result = common.spend_single(
        ctx, lock, leaf_name="A", signer_key_id=lock.key_id("vault"), extra_items=[],
        payments=payments, trailing=[common.op_return_output(data)], sweep=sweep,
        fee_rate=fee_rate, fee=fee, outpoint=outpoint, title=f"attestation by {lock.name}",
        extra={"payload": env.describe(decoded), "envelope": f"{data.hex()} ({len(data)} B)",
               "change": (f"output #{change_index} -> next vault {next_info['address']} (identity moves)" if next_info
                          else f"output #{change_index} -> {change_to}" if change_to
                          else f"output #{change_index} -> same vault (identity unchanged)")},
        warnings=(["envelope over 80 B: only nodes relaying large OP_RETURNs will take it"] if decoded["large"] else []))

    tx = tx_from_hex(result["tx_hex"])
    broadcast = not ctx.dry_run
    if broadcast:
        if next_info and next_info["lock"]:
            nl = _load_vault(ctx, next_info["lock"])
            nl.record_funding(tx.txid_hex, change_index, tx.vout[change_index].nValue, f"attest change from {lock.name}")
        _append_record(lock, tx, decoded, data, next_info, change_index)
        result["public_record"] = record_path(lock)
        result.setdefault("links", {})
        if next_info:
            result["links"]["next_vault"] = ctx.cfg.address_url(next_info["address"])
        result.setdefault("next", []).append(f"anyone can check it: stx attest verify {tx.txid_hex} "
                                             f"--expect-vault {lock.address}")
    else:
        result["public_record"] = "not written (--dry-run)"
    return result


def _append_record(lock, tx, decoded, data, next_info, change_index):
    path = record_path(lock)
    if os.path.exists(path):
        with open(path) as f:
            rec = json.load(f)
    else:
        rec = {"format": "shrincstx-attestations", "version": 1, "identity": lock.data["params"].get("identity"),
               "vault": lock.address, "attestations": []}
    if any(a["txid"] == tx.txid_hex for a in rec["attestations"]):
        return
    rec["attestations"].append({
        "txid": tx.txid_hex,
        "at": common.now(),
        "vault_address": lock.address,
        "payload": env.jsonable(decoded),
        "envelope_hex": data.hex(),
        "outputs": [_describe_output(i, o) for i, o in enumerate(tx.vout)],
        "change_output": change_index,
        "next_vault": next_info,
    })
    atomic_write_json(path, rec, mode=0o644)


def recover(ctx, name, *, to=(), fee_rate=1.0, fee=None, outpoint=None):
    """Leaf B: the recovery key after the relative timelock; default destination is the P2MR wallet."""
    lock = _load_vault(ctx, name)
    utxo = common.find_utxo(ctx, lock, outpoint, min_confirmations=lock.data["recovery_blocks"])
    common.recovery_check(lock, utxo)
    csv = lock.data["recovery_blocks"]
    return common.spend_single(
        ctx, lock, leaf_name="B", signer_key_id=lock.key_id("recovery"), extra_items=[],
        payments=common.parse_to(ctx, to), sequence=csv, fee_rate=fee_rate, fee=fee, utxo=utxo,
        title=f"recovery of {lock.name}")


def encode_cmd(ctx, *, text=None, doc=None, doc_sha256=None, raw_hex=None, next_index=None, next_vault=None,
               chain=False, allow_large=False):
    """Build an envelope without spending anything."""
    payload = payload_from(text=text, doc=doc, doc_sha256=doc_sha256, raw_hex=raw_hex)
    if payload is None and next_index is not None:
        if not 0 <= next_index <= 255:
            raise LockError("--next-index: 0..255")
        payload = (env.KIND_NEXT_INDEX, bytes([next_index]))
    if payload is None and next_vault:
        payload = (env.KIND_NEXT_PROGRAM, _next_target(ctx, next_vault)[0])
    if payload is None:
        raise LockError("give a payload flag")
    data = env.encode(*payload, env.FLAG_CHAIN if chain else 0, allow_large=allow_large)
    d = env.decode(data)
    out = {"title": "PQAT envelope (not sent)", "hex": data.hex(), "size": f"{len(data)} B",
           "decoded": env.describe(d), "op_return_script": bytes(common.op_return_output(data).scriptPubKey).hex()}
    if d["kind"] == env.KIND_NEXT_PROGRAM:
        out["next_vault_address"] = address_of_program(d["body"])
    return out


# ---------------------------------------------------------------------------
# Verification (no secrets): everything is recomputed from the transaction and its prevouts
# ---------------------------------------------------------------------------
def fetch_tx_hex(ctx, txid):
    """Raw tx hex from the local node (txindex or mempool), else from the explorer."""
    try:
        r = ctx.node.getrawtransaction(txid)
        h = r["hex"] if isinstance(r, dict) else r
        if h:
            return h
    except (NodeError, AttributeError, KeyError, TypeError):
        pass
    return ctx.esplora.tx_hex(txid)


def _get_tx(ctx, txid, fetch):
    try:
        h = (fetch or (lambda t: fetch_tx_hex(ctx, t)))(txid)
    except EsploraError as e:
        raise LockError(f"cannot fetch {txid}: {e}") from None
    tx = tx_from_hex(h)
    if tx.txid_hex != txid:  # never trust the source: the bytes must hash to the txid asked for
        raise LockError(f"fetched data for {txid} hashes to {tx.txid_hex}")
    return tx


def leaf_shape(script):
    """("A", pk) for `<pk> CHECKSIG`, ("B", pk, csv) for `<csv> CSV DROP <pk> CHECKSIG`, else None."""
    try:
        items = list(CScript(bytes(script)).raw_iter())
    except Exception:
        return None
    ops = [(op, data) for op, data, _ in items]

    def is_pk(it):
        return it[1] is not None and kind_of_pubkey(it[1]) is not None  # SHRINCS (0x01) or hybrid (0x07)

    if len(ops) == 2 and is_pk(ops[0]) and ops[1][0] == OP_CHECKSIG:
        return ("A", ops[0][1])
    if (len(ops) == 5 and ops[1][0] == OP_CHECKSEQUENCEVERIFY and ops[2][0] == OP_DROP and is_pk(ops[3])
            and ops[4][0] == OP_CHECKSIG):
        op, data = ops[0]
        if data is not None:
            csv = int.from_bytes(data, "little")
        elif 0x51 <= op <= 0x60:
            csv = op - 0x50
        else:
            return None
        return ("B", ops[3][1], csv)
    return None


def verify(ctx, txid, *, expect_vault=None, input_index=0, fetch=None):
    """Check that `txid` is an attestation signed by the vault it spends, and decode it.

    fetch: optional callable txid -> raw hex (defaults to the node, then the explorer)."""
    checks, failed = {}, []

    def check(name, ok, detail):
        checks[name] = ("ok: " if ok else "FAIL: ") + detail
        if not ok:
            failed.append(f"{name}: {detail}")
        return ok

    tx = _get_tx(ctx, txid, fetch)
    if not 0 <= input_index < len(tx.vin):
        raise LockError(f"{txid} has {len(tx.vin)} inputs; no input {input_index}")
    # The sighash commits to the amount and scriptPubKey of every input, so fetch every prevout.
    spent = []
    for vin in tx.vin:
        ptxid = f"{vin.prevout.hash:064x}"
        ptx = _get_tx(ctx, ptxid, fetch)
        if vin.prevout.n >= len(ptx.vout):
            raise LockError(f"prevout {ptxid}:{vin.prevout.n} does not exist")
        spent.append(ptx.vout[vin.prevout.n])
    prev = spent[input_index]
    prev_spk = bytes(prev.scriptPubKey)
    vin = tx.vin[input_index]
    outpoint = f"{vin.prevout.hash:064x}:{vin.prevout.n}"

    if not (len(prev_spk) == 34 and prev_spk[:2] == b"\x52\x20"):
        raise LockError(f"input {input_index} spends {outpoint}, which is not a P2MR output")
    program = prev_spk[2:]
    vault = address_of_program(program)

    wit = tx.wit.vtxinwit[input_index].scriptWitness.stack if input_index < len(tx.wit.vtxinwit) else []
    if len(wit) != 3:
        raise LockError(f"input {input_index} witness has {len(wit)} items; an attest vault spend has 3 "
                        "[signature, leaf script, control block]")
    sig, script, cb = (bytes(x) for x in wit)
    shape = leaf_shape(script)
    if shape is None:
        shape_text = f"not an attest vault leaf: {p2mr.disasm(script)}"
    elif shape[0] == "A":
        shape_text = "leaf A: <shrincs_pk> OP_CHECKSIG"
    else:
        shape_text = f"leaf B (recovery): {shape[2]} CSV DROP <shrincs_pk> OP_CHECKSIG"
    check("leaf_shape", shape is not None, shape_text)
    leaf_version = cb[0] & 0xfe if cb else None
    check("leaf_version", leaf_version == p2mr.LEAF_VERSION_PQC,
          f"{leaf_version:#04x}" if leaf_version is not None else "empty control block")
    # Recompute the Merkle root from the revealed leaf and its path; it must be the spent output's program.
    check("control_block", p2mr.verify_control_block(script, cb, program),
          f"leaf + path hash to the spent program {program.hex()[:16]}…")
    if expect_vault:
        check("expected_vault", expect_vault == vault, f"spent from {vault}, expected {expect_vault}")
    pk = shape[1] if shape else None
    if pk is not None and leaf_version == p2mr.LEAF_VERSION_PQC:
        leaf = LeafInfo(script, leaf_version, cb[1:], p2mr.leaf_hash(script))
        # Independent sighash over this tx and all spent outputs (SIGHASH_ALL: every output, incl. OP_RETURN).
        # key_version is the key's type byte, so a hybrid key's sighash differs from a plain SHRINCS one.
        ok = p2mr.verify_input_sig(pk, sig, tx, spent, input_index, leaf)
        scheme = "hybrid (secp256k1 + P-521 + SHRINCS)" if kind_of_pubkey(pk) == "hybrid" else "SHRINCS"
        check("signature", ok, f"{len(sig)} B {scheme} signature, SIGHASH_ALL, by {common.describe_key(pk)}")
    else:
        check("signature", False, "no SHRINCS key to check against")

    decoded, ret_index = None, None
    try:
        ret_index, decoded = env.from_tx(tx)
        check("envelope", True, f"output #{ret_index} (last): {env.describe(decoded)}")
    except env.EnvelopeError as e:
        check("envelope", False, str(e))

    outputs = [_describe_output(i, o) for i, o in enumerate(tx.vout)]
    chain = None
    if decoded:
        chain = _chain_info(decoded, tx, ret_index, vault)
        if chain and chain.get("error"):
            check("next_vault", False, chain["error"])
    back = [o["n"] for o in outputs if o.get("address") == vault]

    result = {
        "title": f"attestation {txid}: " + ("VALID" if not failed else "INVALID"),
        "vault": vault,
        "spent": f"{outpoint} ({prev.nValue} sats), input {input_index}",
        "leaf": (shape[0] if shape else "?"),
        "signer_pubkey": pk.hex() if pk else "?",
        "checks": checks,
        "payload": env.jsonable(decoded) if decoded else None,
        "outputs": [f"#{o['n']} {o['sats']} sats -> {o.get('address') or 'OP_RETURN ' + o.get('data', '')}"
                    for o in outputs],
        "change_to_same_vault": back or "none",
        "chain": chain or "none",
        "links": {"tx": ctx.cfg.tx_url(txid), "vault": ctx.cfg.address_url(vault)},
    }
    if chain and chain.get("next_vault"):
        result["links"]["next_vault"] = ctx.cfg.address_url(chain["next_vault"])
    if failed:
        err = LockError("verification failed: " + "; ".join(failed))
        err.result = result
        raise err
    return result


def _chain_info(d, tx, ret_index, vault):
    """Where the identity goes next, per the envelope."""
    info = {"chain_flag": d["chain"]}
    target = None
    if d["kind"] == env.KIND_NEXT_INDEX:
        i = d["next_index"]
        if i >= len(tx.vout) or i == ret_index:
            return {**info, "error": f"next vault index {i} is not a payment output"}
        target = address_of_spk(bytes(tx.vout[i].scriptPubKey))
        info["next_vault_output"] = i
    elif d["kind"] == env.KIND_NEXT_PROGRAM:
        target = address_of_program(d["body"])
        hits = [i for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey) == p2mr.spk_of_program(d["body"])]
        info["funded_in_this_tx"] = hits or "no (announced only)"
    elif d["chain"]:
        # CHAIN with another payload: the continuing output is the change, just before the OP_RETURN.
        if ret_index == 0:
            return {**info, "error": "CHAIN flag but no output before the OP_RETURN"}
        target = address_of_spk(bytes(tx.vout[ret_index - 1].scriptPubKey))
        info["next_vault_output"] = ret_index - 1
    else:
        return None
    if target is None or not target.startswith(f"{HRP}1z"):
        return {**info, "error": f"next vault {target or '?'} is not a P2MR address"}
    info["next_vault"] = target
    info["same_as_signer"] = target == vault
    return info


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def _payload_flags(p, *, attest_mode):
    g = p.add_mutually_exclusive_group()
    g.add_argument("--text", help="kind 1: a UTF-8 statement")
    g.add_argument("--doc", metavar="FILE", help="kind 2: SHA-256 of this file")
    g.add_argument("--doc-sha256", metavar="HEX", help="kind 2: a SHA-256 given as hex")
    g.add_argument("--raw-hex", metavar="HEX", help="kind 5: raw bytes")
    if attest_mode:
        g.add_argument("--announce-next", action="store_true",
                       help="only announce --next-vault (kind 3, or kind 4 with --next-vault-program)")
    else:
        g.add_argument("--next-index", type=int, metavar="N", help="kind 3: next vault is output N")
        g.add_argument("--next-vault", metavar="LOCK|ADDR", help="kind 4: next vault's P2MR program")
        p.add_argument("--chain", action="store_true", help="set flag bit 0 (CHAIN)")
    p.add_argument("--allow-large", action="store_true",
                   help=f"envelope up to {env.MAX_LARGE} B instead of {env.MAX_DEFAULT} B")


def _payload_kwargs(a):
    return dict(text=a.text, doc=a.doc, doc_sha256=a.doc_sha256, raw_hex=a.raw_hex)


def _verify_cli(ctx, a):
    # On failure the CLI prints the attached report (e.result) before the error.
    return verify(ctx, a.txid, expect_vault=a.expect_vault, input_index=a.input)


def register(sub):
    p = sub.add_parser("attest", help="PQAT attestations (OP_RETURN) signed by a reusable SHRINCS vault",
                       description="A vault is a P2MR lock: leaf A <vault_pk> CHECKSIG signs attestations; "
                                   "leaf B is a timelocked recovery. Each attestation spends to payments, change "
                                   "(by default back to the same vault) and one PQAT v2 OP_RETURN, last.")
    s = p.add_subparsers(dest="attest_cmd", required=True)

    n = s.add_parser("new", help="make a vault (your identity's address)")
    n.add_argument("name")
    n.add_argument("--vault-key", metavar="KEY_ID", help="keystore key for leaf A (default NAME-vault; made if missing)")
    n.add_argument("--recovery-key", metavar="KEY_ID", help="key for leaf B (default: the vault key)")
    n.add_argument("--recovery-blocks", type=int, default=common.DEFAULT_RECOVERY_BLOCKS,
                   help=f"leaf B relative timelock (default {common.DEFAULT_RECOVERY_BLOCKS})")
    n.add_argument("--hybrid", action="store_true",
                   help="hybrid keys (type 0x07): every signature is secp256k1 + P-521 + SHRINCS, all must verify")
    n.set_defaults(func=lambda ctx, a: new(ctx, a.name, vault_key=a.vault_key, recovery_key=a.recovery_key,
                                           recovery_blocks=a.recovery_blocks, hybrid=a.hybrid))

    t = s.add_parser("attest", help="sign a payload with the vault (leaf A)")
    t.add_argument("name")
    _payload_flags(t, attest_mode=True)
    t.add_argument("--to", action="append", default=[], metavar="ADDR:SATS", help="a payment (repeatable)")
    c = t.add_mutually_exclusive_group()
    c.add_argument("--next-vault", metavar="LOCK", help="send the change to another attest vault: rotate the identity")
    c.add_argument("--change-to", metavar="ADDR", help="send the change elsewhere (default: back to this vault)")
    t.add_argument("--next-vault-program", action="store_true",
                   help="with --next-vault and no payload: name it by P2MR program (kind 4) not output index (kind 3)")
    t.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    t.add_argument("--fee", type=int, help="absolute fee in sats")
    t.add_argument("--outpoint", metavar="TXID:N", help="the vault coin to spend (default: the largest)")
    t.set_defaults(func=lambda ctx, a: attest(
        ctx, a.name, **_payload_kwargs(a), announce_next=a.announce_next, to=a.to, next_vault=a.next_vault,
        next_vault_program=a.next_vault_program, change_to=a.change_to, fee_rate=a.fee_rate, fee=a.fee,
        outpoint=a.outpoint, allow_large=a.allow_large))

    r = s.add_parser("recover", help="spend the vault with the recovery key after the timelock (leaf B)")
    r.add_argument("name")
    r.add_argument("--to", action="append", default=[], metavar="ADDR[:SATS]",
                   help="destination(s); default: the P2MR wallet")
    r.add_argument("--fee-rate", type=float, default=1.0)
    r.add_argument("--fee", type=int)
    r.add_argument("--outpoint", metavar="TXID:N")
    r.set_defaults(func=lambda ctx, a: recover(ctx, a.name, to=a.to, fee_rate=a.fee_rate, fee=a.fee,
                                               outpoint=a.outpoint))

    v = s.add_parser("verify", help="check an attestation from the chain alone (no secrets)")
    v.add_argument("txid")
    v.add_argument("--expect-vault", metavar="ADDR", help="the vault address you learned out of band")
    v.add_argument("--input", type=int, default=0, help="input index (default 0)")
    v.set_defaults(func=_verify_cli)

    e = s.add_parser("encode", help="show the envelope bytes for a payload, without spending")
    _payload_flags(e, attest_mode=False)
    e.set_defaults(func=lambda ctx, a: encode_cmd(ctx, **_payload_kwargs(a), next_index=a.next_index,
                                                  next_vault=a.next_vault, chain=a.chain, allow_large=a.allow_large))
