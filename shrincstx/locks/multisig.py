"""Multisig lock: the holder AND k of n co-signers, every key SHRINCS (port of PQSB's pqsb_multisig.py).

PQSB's multisig made only the holder's part post-quantum and enforced policy with classical ECDSA co-signers.
Here every key is a SHRINCS key in a 0xc2 (tapscript-rules) leaf, so the whole spend is post-quantum:

    leaf A (normal):   <holder> OP_CHECKSIGVERIFY <c1> OP_CHECKSIG <c2> OP_CHECKSIGADD .. <cn> OP_CHECKSIGADD <k> OP_NUMEQUAL
                       witness (bottom first): sig_cn .. sig_c2 sig_c1 holder_sig  (b"" for a co-signer who did not sign)
    leaf B (recovery): <csv> OP_CHECKSEQUENCEVERIFY OP_DROP <c1> OP_CHECKSIG <c2> OP_CHECKSIGADD .. <k> OP_NUMEQUAL
                       witness: sig_cn .. sig_c1, nSequence = csv: the co-signers alone, after the delay, if the
                       holder's key is lost.

The holder can never spend alone (a stolen holder keystore is not enough), and the co-signers alone need to wait.
Flow: prepare (holder) -> cosign (each co-signer, on its own machine and keystore) -> finalize (holder).

OP_CHECKMULTISIG is disabled in tapscript, hence OP_CHECKSIGADD. PQSB's --holder-key (the holder also one of the n)
is dropped: the holder's signature is already required by leaf A's OP_CHECKSIGVERIFY, so counting the holder among
the co-signers would only let the holder cover a co-signer's vote, i.e. weaken the policy check.
"""
import json
import os

from test_framework import segwit_addr
from test_framework.messages import tx_from_hex
from test_framework.p2mr import KEY_TYPE_SHRINCS, LEAF_VERSION_PQC, P2MRLeafInfo
from test_framework.script import (
    OP_0,
    OP_1,
    OP_16,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_NUMEQUAL,
    OP_RETURN,
    CScript,
)

from .. import p2mr
from ..config import HRP
from ..keystore import (HYBRID_CLASSICAL_SIG_SIZE, KIND_HYBRID, STATELESS_SIG_SIZE, atomic_write_json,
                        kind_of_pubkey, stateful_sig_size)
from ..node import NodeError
from ..report import emit
from . import common
from .common import LockError

LOCK_TYPE = "multisig"
MAX_KEYS = 16             # OP_16, the largest threshold a small-number opcode pushes
PUBKEY_SIZES = "49 (0x01 SHRINCS) or 147 (0x07 hybrid SHRINCS+P-521+secp256k1)"
POLICY_RULES = ("allowed_addresses", "max_output_sats", "max_total_sats", "max_fee", "max_fee_rate",
                "allow_op_return")
MIN_SIG_SIZE = stateful_sig_size(0) + 1      # 549 B: smallest stateful SHRINCS signature + hash type
MAX_STATEFUL_SIG_SIZE = stateful_sig_size(64) + 1  # 1564 B: largest stateful one (counter 64) + hash type


# ---------------------------------------------------------------------------
# Scripts
# ---------------------------------------------------------------------------
def cosigner_ops(cosigners, k):
    """`<c1> OP_CHECKSIG <c2> OP_CHECKSIGADD .. <cn> OP_CHECKSIGADD <k> OP_NUMEQUAL` as a CScript list."""
    ops = [cosigners[0], OP_CHECKSIG]
    for c in cosigners[1:]:
        ops += [c, OP_CHECKSIGADD]
    return ops + [k, OP_NUMEQUAL]


def leaf_a(holder, cosigners, k):
    return CScript([holder, OP_CHECKSIGVERIFY, *cosigner_ops(cosigners, k)])


def leaf_b(csv_blocks, cosigners, k):
    return common.recovery_leaf(csv_blocks, cosigner_ops(cosigners, k))


def _small_num(op, data):
    if data is not None:
        if not data or len(data) > 4 or data[-1] & 0x80:
            return None if data else 0
        return int.from_bytes(data, "little")
    if op == OP_0:
        return 0
    if OP_1 <= op <= OP_16:
        return op - OP_1 + 1
    return None


def _is_key(data):
    """A typed 0xc2 key this tool can sign for: SHRINCS (0x01, 49 B) or hybrid (0x07, 147 B)."""
    return data is not None and kind_of_pubkey(data) is not None


def parse_leaf(script):
    """Recognise leaf A or B of a multisig lock. Returns {kind, holder, cosigners, threshold, csv} or None."""
    try:
        items = [(op, data) for op, data, _ in CScript(bytes(script)).raw_iter()]
    except Exception:
        return None
    out = {"kind": "A", "holder": None, "csv": None}
    if len(items) >= 3 and items[1][0] == OP_CHECKSEQUENCEVERIFY and items[2][0] == OP_DROP:
        out.update(kind="B", csv=_small_num(*items[0]))
        if out["csv"] is None:
            return None
        items = items[3:]
    elif len(items) >= 2 and _is_key(items[0][1]) and items[1][0] == OP_CHECKSIGVERIFY:
        out["holder"] = items[0][1]
        items = items[2:]
    else:
        return None
    # <c1> CHECKSIG (<ci> CHECKSIGADD)* <k> NUMEQUAL
    if len(items) < 4 or len(items) % 2 or items[-1][0] != OP_NUMEQUAL:
        return None
    k = _small_num(*items[-2])
    pairs = [items[i:i + 2] for i in range(0, len(items) - 2, 2)]
    cos = []
    for i, ((_, key), (op, _)) in enumerate(pairs):
        if not _is_key(key) or op != (OP_CHECKSIG if i == 0 else OP_CHECKSIGADD):
            return None
        cos.append(bytes(key))
    if k is None or not 1 <= k <= len(cos):
        return None
    out.update(cosigners=cos, threshold=k)
    return out


def leaf_info(script, cb):
    """A leaf object for the sighash, built only from what a request carries (script + control block)."""
    cb = bytes(cb)
    version = cb[0] & 0xfe
    return P2MRLeafInfo(CScript(bytes(script)), version, cb[1:], p2mr.leaf_hash(script, version))


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _load_json(path, what):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise LockError(f"cannot read {what} {path}: {e}")


def parse_pubkey(arg):
    """A co-signer key: hex of a typed 0xc2 key (49-byte SHRINCS or 147-byte hybrid) or a KEY_ID.pub.json file.

    Returns (key_id or None, pubkey bytes)."""
    key_id = None
    if arg.endswith(".json") or os.path.exists(arg):
        d = _load_json(arg, "public key file")
        key_id, arg = d.get("key_id"), d.get("pubkey", "")
    try:
        pk = bytes.fromhex(arg)
    except ValueError:
        raise LockError(f"{arg!r}: not hex and not a public key file")
    if not _is_key(pk):
        raise LockError(f"{arg[:20]}...: a key is {PUBKEY_SIZES} bytes ({len(pk)} bytes given)")
    return key_id, pk


def spk_text(spk):
    """An output script as an address (any witness version), OP_RETURN text, or hex."""
    spk = bytes(spk)
    if spk[:1] == bytes([OP_RETURN]):
        try:
            data = next((d for _, d, _ in CScript(spk[1:]).raw_iter() if d is not None), b"")
        except Exception:
            data = spk[1:]
        try:
            return f"OP_RETURN {data.decode('utf-8')!r}"
        except UnicodeDecodeError:
            return f"OP_RETURN {data.hex()}"
    if len(spk) >= 4 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2:
        ver = 0 if spk[0] == 0 else spk[0] - 0x50
        addr = segwit_addr.encode_segwit_address(HRP, ver, spk[2:])
        if addr:
            return addr
    return spk.hex()


def _cosign_path(lock):
    return os.path.splitext(lock.path)[0] + ".cosign.json"


def _request_path(lock):
    return os.path.join(os.path.dirname(lock.path), f"{lock.name}.request.json")


def _load_multisig(ctx, name):
    lock = common.Lock.load(ctx.cfg, name)
    if lock.type != LOCK_TYPE:
        raise LockError(f"{lock.name} is a {lock.type} lock, not multisig")
    return lock


def _cosigners(lock):
    return [bytes.fromhex(h) for h in lock.data["params"]["cosigners"]]


def _cosigner_label(lock_keys, i, pk):
    rec = lock_keys.get(f"cosigner{i + 1}") if lock_keys else None
    kid = rec.get("id") if rec else None
    return f"co-signer {i + 1}" + (f" ({kid})" if kid else "") + f" {pk[1:5].hex()}…"


def witness_sizes(n, k, holder_size, cosigner_size):
    """Leaf A/B stack item sizes (bottom first): k signatures, n-k empty items, then the holder's (leaf A)."""
    sizes = [cosigner_size] * k + [0] * (n - k)
    return sizes + ([holder_size] if holder_size is not None else [])


# ---------------------------------------------------------------------------
# keygen / new / join
# ---------------------------------------------------------------------------
def keygen(ctx, key_id, ks=None, out=None, hybrid=False):
    """A co-signer makes its own key (in its own keystore) and publishes {key_id, pubkey}.

    hybrid: key type 0x07 (SHRINCS + P-521 + secp256k1), so its signatures need all three schemes."""
    ks = ks or ctx.keystore
    pk = ks.new_key(key_id, kind=KIND_HYBRID if hybrid else "shrincs")
    out = out or os.path.join(ctx.cfg.locks_dir, f"{key_id}.pub.json")
    atomic_write_json(out, {"format": "shrincstx-multisig-pubkey", "key_id": key_id, "pubkey": pk.hex()}, mode=0o644)
    return {
        "title": f"co-signer key {key_id}",
        "keystore": ks.path,
        "pubkey": pk.hex(),
        "key_type": common.describe_key(pk),
        "public_file": out,
        "stateful_signatures": "65 (counters 0-64), then stateless",
        "next": [f"give {out} (or the pubkey hex) to the holder: stx multisig new NAME --cosigner {out} ..."],
    }


def new(ctx, name, cosigner_args, threshold, holder_key=None, recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS,
        holder_hybrid=False, recovery="cosigners", recovery_pubkey=None):
    """recovery: who spends leaf B after recovery_blocks: "cosigners" (k-of-n, default), "holder" (the
    holder alone), "key" (a separate new key) or "external" (recovery_pubkey, an outside key)."""
    if recovery not in ("cosigners", "holder", "key", "external"):
        raise LockError("recovery: cosigners, holder, key or external")
    parsed = [parse_pubkey(a) for a in cosigner_args]
    cos = [pk for _, pk in parsed]
    if not 1 <= len(cos) <= MAX_KEYS:
        raise LockError(f"1 to {MAX_KEYS} co-signers (--cosigner), {len(cos)} given")
    if not 1 <= threshold <= len(cos):
        raise LockError(f"--threshold must be 1..{len(cos)}")
    if len(set(cos)) != len(cos):
        raise LockError("a co-signer key is given twice")
    base = os.path.splitext(os.path.basename(common.Lock.path_for(ctx.cfg, name)))[0]
    holder_id = holder_key or f"{base}-holder"
    holder = common.ensure_key(ctx.keystore, holder_id, KIND_HYBRID if holder_hybrid else "shrincs")
    if holder in cos:
        raise LockError("the holder key is also a co-signer key: the holder would count twice")
    if recovery == "cosigners":
        b_script, rec_record = leaf_b(recovery_blocks, cos, threshold), None
        b_role = f"recovery: {threshold}-of-{len(cos)} co-signers alone, {recovery_blocks} blocks after funding"
    else:
        rec_pk, rec_record = common.recovery_key(ctx.keystore, base, recovery, own_pk=holder, pubkey=recovery_pubkey)
        if rec_pk in cos:
            raise LockError("the recovery key is also a co-signer key")
        b_script = common.recovery_leaf(recovery_blocks, [rec_pk, OP_CHECKSIG])
        who = {"holder": "the holder alone", "key": "the recovery key", "external": "an outside key"}[recovery]
        b_role = f"recovery: {who}, {recovery_blocks} blocks after funding"
    leaves = [
        ("A", leaf_a(holder, cos, threshold), f"normal spend: holder AND {threshold}-of-{len(cos)} co-signers"),
        ("B", b_script, b_role),
    ]
    keys = {"holder": common.key_record(ctx.keystore, holder_id)}
    if rec_record:
        keys["recovery"] = rec_record
    for i, (kid, pk) in enumerate(parsed):
        keys[f"cosigner{i + 1}"] = {"id": kid, "pubkey": pk.hex()}
    lock = common.Lock.create(ctx.cfg, name, LOCK_TYPE, leaves, keys=keys,
                              params={"threshold": threshold, "cosigners": [c.hex() for c in cos],
                                      "recovery": recovery},
                              recovery_blocks=recovery_blocks)
    cosign_file = write_cosign_file(lock)
    return {
        "title": f"new multisig lock {lock.name}",
        "address": lock.address,
        "lock_file": lock.path,
        "cosign_file": f"{cosign_file} (public: give it to the co-signers)",
        "holder_key": f"{holder_id} in {ctx.keystore.path}",
        "policy": f"holder + {threshold} of {len(cos)} co-signers; {b_role}",
        "leaves": {n: f"{v['role']}: {v['asm']}" for n, v in lock.data["leaves"].items()},
        "next": [f"stx fund {lock.name} --sats N", f"stx multisig prepare {lock.name} --to ADDR[:SATS] ..."],
    }


def single_key_recovery(lock):
    """True when leaf B is `<csv> CSV DROP <key> CHECKSIG` (holder, recovery or outside key)."""
    return common.parse_single_recovery(lock.leaf("B").script) is not None


def recover(ctx, name, *, to=(), fee_rate=1.0, fee=None, outpoint=None):
    """Leaf B of a one-key recovery: that key signs once the coin is `recovery_blocks` deep."""
    lock = _load_multisig(ctx, name)
    if not single_key_recovery(lock):
        raise LockError(f"{lock.name}'s leaf B needs {lock.data['params']['threshold']} co-signers: "
                        f"stx multisig prepare {lock.name} --recovery")
    signer = common.recovery_signer(lock, "holder")
    utxo = common.find_utxo(ctx, lock, outpoint, min_confirmations=lock.data["recovery_blocks"])
    common.recovery_check(lock, utxo)
    csv = lock.data["recovery_blocks"]
    return common.spend_single(ctx, lock, leaf_name="B", signer_key_id=signer, payments=common.parse_to(ctx, to),
                               sequence=csv, fee_rate=fee_rate, fee=fee, utxo=utxo,
                               title=f"multisig {lock.name}: one-key recovery after {csv} blocks")


def write_cosign_file(lock):
    """The public description co-signers check membership against (and keep, to run a leaf B recovery)."""
    data = dict(lock.data, fundings=[], spends=[])
    doc = {
        "format": "shrincstx-multisig-cosign",
        "version": 1,
        "name": lock.name,
        "address": lock.address,
        "threshold": lock.data["params"]["threshold"],
        "cosigners": lock.data["params"]["cosigners"],
        "holder_pubkey": lock.data["keys"]["holder"]["pubkey"],
        "recovery_blocks": lock.data["recovery_blocks"],
        "lock": data,
    }
    path = _cosign_path(lock)
    atomic_write_json(path, doc, mode=0o644)
    return path


def _check_cosign_doc(doc):
    if doc.get("format") != "shrincstx-multisig-cosign":
        raise LockError("not a multisig cosign file")
    lock = common.Lock("", doc["lock"])
    if lock.type != LOCK_TYPE or p2mr.address_of(lock.tree) != lock.address or lock.address != doc["address"]:
        raise LockError("cosign file: the scripts do not match its address")
    a, b = parse_leaf(lock.leaf("A").script), parse_leaf(lock.leaf("B").script)
    if b is None and common.parse_single_recovery(lock.leaf("B").script):  # a one-key recovery leaf
        b = dict(a or {}, kind="B")
    if not a or not b or a["kind"] != "A" or b["kind"] != "B" or a["cosigners"] != b["cosigners"] \
            or a["threshold"] != b["threshold"] or [c.hex() for c in a["cosigners"]] != doc["cosigners"] \
            or a["threshold"] != doc["threshold"]:
        raise LockError("cosign file: leaves are not a multisig lock matching its stated keys and threshold")
    return lock, a


def join(ctx, cosign_file, key_id=None, ks=None):
    """A co-signer checks a cosign file and keeps a lock file copy, so it can `status` and run a recovery."""
    doc = _load_json(cosign_file, "cosign file")
    lock, a = _check_cosign_doc(doc)
    member = None
    if key_id:
        ks = ks or ctx.keystore
        pk = ks.pubkey(key_id)
        if pk not in a["cosigners"]:
            raise LockError(f"key {key_id} is not a co-signer of {lock.address}")
        member = a["cosigners"].index(pk)
    path = common.Lock.path_for(ctx.cfg, lock.name)
    if os.path.exists(path):
        existing = _load_json(path, "lock file")
        if existing.get("address") != lock.address:
            raise LockError(f"{path} exists for another address")
    else:
        common.Lock(path, dict(doc["lock"])).save()
    return {
        "title": f"joined multisig lock {lock.name}",
        "address": lock.address,
        "lock_file": path,
        "policy": f"holder + {a['threshold']} of {len(a['cosigners'])}; recovery after {doc['recovery_blocks']} blocks",
        "you_are": f"co-signer {member + 1}" if member is not None else "(no --key given: membership not checked)",
    }


# ---------------------------------------------------------------------------
# prepare (holder, or co-signers for a recovery)
# ---------------------------------------------------------------------------
def prepare(ctx, name, *, to=(), fee_rate=1.0, fee=None, outpoint=None, op_return_text=None, recovery=False,
            out=None):
    lock = _load_multisig(ctx, name)
    if recovery and single_key_recovery(lock):
        raise LockError(f"{lock.name}'s leaf B needs one key, not the co-signers: stx multisig recover {lock.name}")
    leaf_name = "B" if recovery else "A"
    leaf = lock.leaf(leaf_name)
    cos, k = _cosigners(lock), lock.data["params"]["threshold"]
    utxo = common.find_utxo(ctx, lock, outpoint)
    payments = common.parse_to(ctx, to)
    sweep = common.remainder_target(ctx, payments)
    trailing = [common.op_return_output(op_return_text.encode())] if op_return_text else []
    sequence = lock.data["recovery_blocks"] if recovery else common.SEQUENCE_RBF

    # Fee sizing: the transaction is fixed once co-signers sign, so size for the largest witness we expect.
    # Co-signers sign on other machines, so we cannot know their counters: assume the largest stateful
    # signature (counter 64, 1563 B + hash type), or a stateless one with --stateless. The holder's next
    # signature size is known exactly from its keystore. Overestimating only raises the fee rate a little.
    co_size = STATELESS_SIG_SIZE + 1 if ctx.stateless else MAX_STATEFUL_SIG_SIZE
    if any(kind_of_pubkey(c) == KIND_HYBRID for c in cos):
        co_size += HYBRID_CLASSICAL_SIG_SIZE  # a hybrid signature adds secp256k1 (64 B) + P-521 (132 B)
    holder_size = None if recovery else ctx.keystore.expected_sig_size(lock.key_id("holder"), ctx.stateless)
    sizes = common.leaf_witness_sizes(lock, leaf_name, witness_sizes(len(cos), k, holder_size, co_size))
    tx, fee, labels = common.plan_tx(utxo, payments, trailing, sweep, sequence, sizes, fee_rate=fee_rate, fee=fee)
    vsize = common.vsize_with_witness(tx, [sizes])

    warnings = []
    if recovery and utxo.confirmations < lock.data["recovery_blocks"]:
        warnings.append(f"leaf B unlocks after {lock.data['recovery_blocks']} confirmations; the coin has "
                        f"{utxo.confirmations}. Co-signers may sign now; finalize refuses until then")
    request = {
        "format": "shrincstx-multisig-request",
        "version": 1,
        "lock": lock.name,
        "address": lock.address,
        "leaf": leaf_name,
        "leaf_role": lock.data["leaves"][leaf_name]["role"],
        "leaf_script": bytes(leaf.script).hex(),
        "leaf_asm": lock.data["leaves"][leaf_name]["asm"],
        "control_block": p2mr.control_block(leaf).hex(),
        "unsigned_tx": tx.serialize().hex(),
        "txid": tx.txid_hex,
        "spent_outputs": [{"txid": utxo.txid, "vout": utxo.vout, "amount": utxo.sats, "spk": utxo.spk.hex()}],
        "cosigners": [c.hex() for c in cos],
        "threshold": k,
        "recovery_blocks": lock.data["recovery_blocks"],
        "fee": fee,
        "vsize_estimate": vsize,
        "outputs": [{"sats": o.nValue, "to": lbl or spk_text(o.scriptPubKey)} for o, lbl in zip(tx.vout, labels)],
        "created": common.now(),
        # No sighash here on purpose: each co-signer recomputes it from the transaction and spent outputs.
    }
    path = out or _request_path(lock)
    atomic_write_json(path, request, mode=0o644)
    return {
        "title": f"signing request for {lock.name} (leaf {leaf_name})",
        "request": path,
        "txid": tx.txid_hex,
        "spent": f"{utxo.outpoint} ({utxo.sats} sats, {utxo.confirmations} conf)",
        "leaf": f"{leaf_name}: {request['leaf_role']}",
        "outputs": [f"#{i} {o['sats']} sats -> {o['to']}" for i, o in enumerate(request["outputs"])],
        "fee": f"{fee} sats ({fee / vsize:.2f} sat/vB at an estimated {vsize} vB)",
        "signatures_needed": f"{k} of {len(cos)} co-signers" + ("" if recovery else ", then the holder at finalize"),
        "warnings": warnings,
        "next": [f"each co-signer: stx multisig cosign {path} --key KEY_ID [--keystore PATH] [--policy P.json]",
                 f"then: stx multisig finalize {lock.name} SIG.json ..."],
    }


# ---------------------------------------------------------------------------
# cosign (each co-signer, independently)
# ---------------------------------------------------------------------------
def load_policy(path):
    pol = _load_json(path, "policy")
    if not isinstance(pol, dict):
        raise LockError("a policy is a JSON object")
    unknown = set(pol) - set(POLICY_RULES)
    if unknown:  # a misspelt rule silently ignored would be a hole
        raise LockError(f"unknown policy rule(s): {', '.join(sorted(unknown))}; known: {', '.join(POLICY_RULES)}")
    return pol


def check_policy(policy, tx, fee, vsize_min):
    """PQSB's rules, over the outputs as the transaction has them. Returns a list of violations."""
    bad = []
    pay = [o for o in tx.vout if bytes(o.scriptPubKey)[:1] != bytes([OP_RETURN])]
    allowed = policy.get("allowed_addresses")
    if allowed is not None:
        bad += [f"{spk_text(o.scriptPubKey)} is not an allowed address" for o in pay
                if spk_text(o.scriptPubKey) not in allowed]
    if "max_output_sats" in policy:
        bad += [f"an output of {o.nValue:,} sats, over {policy['max_output_sats']:,}" for o in pay
                if o.nValue > policy["max_output_sats"]]
    total = sum(o.nValue for o in pay)
    if "max_total_sats" in policy and total > policy["max_total_sats"]:
        bad.append(f"{total:,} sats paid in all, over {policy['max_total_sats']:,}")
    if "max_fee" in policy and fee > policy["max_fee"]:
        bad.append(f"a fee of {fee:,} sats, over {policy['max_fee']:,}")
    if "max_fee_rate" in policy and fee / vsize_min > policy["max_fee_rate"]:
        bad.append(f"up to {fee / vsize_min:.2f} sat/vB, over {policy['max_fee_rate']}")
    if policy.get("allow_op_return") is False and len(pay) < len(tx.vout):
        bad.append("an OP_RETURN output")
    return bad


def review_request(ctx, req, pubkey, cosign_info=None):
    """Everything a co-signer checks before signing, from the request's raw data only (never its claims).

    Returns (tx, spent_outputs, leaf, shape, fee, (vsize_min, vsize_max), notes)."""
    notes = []
    try:
        tx = tx_from_hex(req["unsigned_tx"])
        script, cb = bytes.fromhex(req["leaf_script"]), bytes.fromhex(req["control_block"])
        spent = req["spent_outputs"]
    except (KeyError, ValueError) as e:
        raise LockError(f"malformed request: {e}")
    if len(tx.vin) != 1 or len(spent) != 1:
        raise LockError("a multisig request spends exactly one input")
    so = spent[0]
    prev = tx.vin[0].prevout
    if (f"{prev.hash:064x}", prev.n) != (so["txid"], so["vout"]):
        raise LockError("the transaction does not spend the outpoint the request names")
    if req.get("txid") and req["txid"] != tx.txid_hex:
        raise LockError("the request's txid is not that of its transaction")
    spk = bytes.fromhex(so["spk"])
    if len(spk) != 34 or spk[:2] != bytes([0x52, 0x20]):
        raise LockError("the spent output is not a P2MR output")
    program = spk[2:]
    # The leaf script must be committed to by the coin's Merkle root, or the signature would be for nothing.
    if not p2mr.verify_control_block(script, cb, program):
        raise LockError("the leaf script and control block do not lead to the spent output's Merkle root")
    if cb[0] & 0xfe != LEAF_VERSION_PQC:
        raise LockError(f"leaf version {cb[0] & 0xfe:#x}, not 0xc2")
    address = segwit_addr.encode_segwit_address(HRP, 2, program)
    if req.get("address") and req["address"] != address:
        raise LockError(f"the request names {req['address']}, but its coin is at {address}")
    shape = parse_leaf(script)
    if not shape:
        raise LockError("the leaf script is not a multisig leaf")
    if pubkey not in shape["cosigners"]:
        raise LockError("your key is not one of this leaf's co-signer keys")
    if shape["kind"] == "B" and tx.vin[0].nSequence != shape["csv"]:
        raise LockError(f"leaf B needs nSequence {shape['csv']}, the transaction has {tx.vin[0].nSequence}")
    if cosign_info:
        info_lock, _ = _check_cosign_doc(cosign_info)
        if info_lock.address != address or bytes(script) not in [bytes(lf.script) for lf in info_lock.tree.leaves.values()]:
            raise LockError(f"the request is not for the lock in your cosign file ({info_lock.address})")
        notes.append(f"lock matches your cosign file ({info_lock.name})")
    else:
        notes.append("no --cosign-info: you checked your key is in the leaf, not that this is the lock you joined")
    # Amount and script of the coin: the sighash commits to both, so a wrong claim only makes our signature
    # invalid. Still ask the node, so the fee we show (and check against policy) is the real one.
    try:
        got = ctx.node.gettxout(so["txid"], so["vout"])
    except (NodeError, OSError) as e:
        got = False
        notes.append(f"node not reachable ({str(e)[:60]}): amount {so['amount']} sats taken from the request")
    if got is None:
        raise LockError(f"{so['txid']}:{so['vout']} is unknown to the node or already spent")
    if got:
        if common._sats(got["value"]) != so["amount"] or bytes.fromhex(got["scriptPubKey"]["hex"]) != spk:
            raise LockError("the node's amount or script for the coin differs from the request's")
        notes.append(f"coin checked with the node ({got.get('confirmations', 0)} confirmations)")
    fee = so["amount"] - sum(o.nValue for o in tx.vout)
    if fee <= 0:
        raise LockError("the outputs take more than the coin")
    spent_outputs = [p2mr.spent_output(so["amount"], spk)]
    n, k = len(shape["cosigners"]), shape["threshold"]
    holder = shape["kind"] == "A"
    hyb = [kind_of_pubkey(c) == KIND_HYBRID for c in shape["cosigners"]]
    extra = HYBRID_CLASSICAL_SIG_SIZE  # hybrid signatures carry secp256k1 + P-521 parts in front
    h_extra = extra if holder and kind_of_pubkey(shape["holder"]) == KIND_HYBRID else 0
    co_lo = MIN_SIG_SIZE + (extra if all(hyb) else 0)
    co_hi = STATELESS_SIG_SIZE + 1 + (extra if any(hyb) else 0)
    lo = [co_lo] * k + [0] * (n - k) + ([MIN_SIG_SIZE + h_extra] if holder else [])
    hi = witness_sizes(n, k, STATELESS_SIG_SIZE + 1 + h_extra if holder else None, co_hi)
    vs = tuple(common.vsize_with_witness(tx, [s + [len(script), len(cb)]]) for s in (lo, hi))
    return tx, spent_outputs, leaf_info(script, cb), shape, fee, vs, notes


def cosign(ctx, request_path, key_id, *, ks=None, policy=None, yes=False, out=None, cosign_info=None,
           confirm=None):
    """Check a signing request independently, apply the policy, and only then sign (uses one SHRINCS counter)."""
    ks = ks or ctx.keystore
    pol = load_policy(policy) if policy else None
    req = _load_json(request_path, "request")
    info = _load_json(cosign_info, "cosign file") if cosign_info else None
    pubkey = ks.pubkey(key_id)
    tx, spent_outputs, leaf, shape, fee, (vs_min, vs_max), notes = review_request(ctx, req, pubkey, info)
    me = shape["cosigners"].index(pubkey)
    n, k = len(shape["cosigners"]), shape["threshold"]
    summary = {
        "title": f"signing request {tx.txid_hex}",
        "lock": f"{req.get('lock', '?')} {segwit_addr.encode_segwit_address(HRP, 2, bytes(spent_outputs[0].scriptPubKey)[2:])}",
        "spends": f"{req['spent_outputs'][0]['txid']}:{req['spent_outputs'][0]['vout']} "
                  f"({spent_outputs[0].nValue:,} sats)",
        "leaf": (f"A: holder + {k} of {n} co-signers" if shape["kind"] == "A" else
                 f"B: RECOVERY, {k} of {n} co-signers WITHOUT the holder, after {shape['csv']} blocks"),
        "you_are": f"co-signer {me + 1} of {n} ({key_id})",
        "outputs": [f"#{i} {o.nValue:,} sats -> {spk_text(o.scriptPubKey)}" for i, o in enumerate(tx.vout)],
        "fee": f"{fee:,} sats, {fee / vs_max:.2f} to {fee / vs_min:.2f} sat/vB "
               f"(final size {vs_min}..{vs_max} vB depending on signature sizes)",
        "checks": notes,
    }
    # Policy BEFORE signing: a refusal must not consume a SHRINCS counter (and is always safe: nothing leaks).
    if pol is not None:
        bad = check_policy(pol, tx, fee, vs_min)
        if bad:
            raise LockError("refused by policy: " + "; ".join(bad))
        summary["policy"] = "every rule holds"
    if not yes:
        emit(summary, ctx.as_json)
        ask = confirm or (lambda: input("sign? [y/N] "))
        try:
            answer = ask().strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            raise LockError("not signed")
        summary = {"title": summary["title"]}
    note = f"multisig:{req.get('lock', '?')} leaf {shape['kind']} cosign {tx.txid_hex}"
    sig, ctr = p2mr.sign_leaf(ks, key_id, tx, spent_outputs, 0, leaf, stateless=ctx.stateless, note=note)
    out = out or f"{os.path.splitext(os.path.splitext(request_path)[0])[0]}.{pubkey[1:5].hex()}.sig.json"
    atomic_write_json(out, {
        "format": "shrincstx-multisig-signature",
        "txid": tx.txid_hex,
        "address": req.get("address"),
        "leaf": shape["kind"],
        "pubkey": pubkey.hex(),
        "signature": sig.hex(),
        "counter": ctr,
        "signed": common.now(),
    }, mode=0o644)
    summary.update({
        "signed": common.describe_sig(key_id, sig, ctr, ks.kind(key_id) == KIND_HYBRID),
        "signature_file": out,
        "next": [f"send {out} to whoever finalizes (the holder; for leaf B any co-signer)"],
    })
    return summary


# ---------------------------------------------------------------------------
# finalize
# ---------------------------------------------------------------------------
def collect_signatures(sig_paths, txid, cosigners, tx, spent_outputs, leaf):
    """Check each signature file; returns {co-signer index: signature}. Any bad file is refused outright."""
    got = {}
    for path in sig_paths:
        s = _load_json(path, "signature file")
        if s.get("txid") != txid:
            raise LockError(f"{path}: a signature for {s.get('txid')}, not the requested {txid} "
                            "(stale: ask for a signature on the current request)")
        try:
            pk, sig = bytes.fromhex(s["pubkey"]), bytes.fromhex(s["signature"])
        except (KeyError, ValueError):
            raise LockError(f"{path}: malformed signature file")
        if pk not in cosigners:
            raise LockError(f"{path}: {pk[1:9].hex()}… is not a co-signer of this lock")
        # Sighash per key: key_version is the key's type byte (0x01 SHRINCS, 0x07 hybrid).
        if not sig or not p2mr.verify_input_sig(pk, sig, tx, spent_outputs, 0, leaf):
            raise LockError(f"{path}: the signature does not verify for this spend")
        got.setdefault(cosigners.index(pk), sig)
    return got


def finalize(ctx, name, sig_paths, request_path=None):
    lock = _load_multisig(ctx, name)
    req = _load_json(request_path or _request_path(lock), "request")
    leaf_name = req.get("leaf")
    if leaf_name not in ("A", "B") or req.get("address") != lock.address:
        raise LockError("the request is not for this lock")
    leaf = lock.leaf(leaf_name)
    if req.get("leaf_script") != bytes(leaf.script).hex() or req.get("control_block") != p2mr.control_block(leaf).hex():
        raise LockError(f"the request's leaf {leaf_name} differs from the lock file's")
    tx = tx_from_hex(req["unsigned_tx"])
    if tx.txid_hex != req.get("txid") or len(tx.vin) != 1 or len(req["spent_outputs"]) != 1:
        raise LockError("malformed request")
    so = req["spent_outputs"][0]
    if bytes.fromhex(so["spk"]) != lock.spk:
        raise LockError("the request's coin is not at this lock's address")
    out = ctx.node.gettxout(so["txid"], so["vout"])
    if not out:
        raise LockError(f"{so['txid']}:{so['vout']} is unknown or already spent")
    utxo = common.Utxo(so["txid"], so["vout"], so["amount"], lock.spk, int(out.get("confirmations", 0)))
    if common._sats(out["value"]) != utxo.sats:
        raise LockError(f"the coin holds {common._sats(out['value'])} sats, the request says {utxo.sats}")
    if leaf_name == "B":
        common.recovery_check(lock, utxo)
    cos, k = _cosigners(lock), lock.data["params"]["threshold"]
    spent_outputs = [utxo.as_spent_output()]
    got = collect_signatures(sig_paths, tx.txid_hex, cos, tx, spent_outputs, leaf)
    if len(got) < k:
        raise LockError(f"{len(got)} valid co-signer signature(s); this lock needs {k} of {len(cos)}")
    # Exactly k: OP_NUMEQUAL compares the count of valid signatures with k, so k+1 would FAIL the spend.
    # Use the lowest-numbered signers; the rest get an empty item ("did not sign", pushes 0 in tapscript).
    used = sorted(got)[:k]
    warnings = []
    if len(got) > k:
        warnings.append(f"{len(got)} signatures given; used co-signers {[i + 1 for i in used]}, left out "
                        f"{[i + 1 for i in sorted(got)[k:]]}")
    # Witness stack, bottom first: sig_cn .. sig_c1 [holder_sig]. The holder's is on top for leaf A's first
    # <holder> OP_CHECKSIGVERIFY; then <c1> OP_CHECKSIG takes sig_c1 (now on top); each <ci> OP_CHECKSIGADD
    # pops pubkey, the running count and then the signature below it, sig_ci. So co-signer i's signature
    # sits i items below the top of the co-signer part: the list is reversed.
    items = [got[i] if i in used else b"" for i in reversed(range(len(cos)))]
    keys = lock.data["keys"]
    sigs = [f"{_cosigner_label(keys, i, cos[i])}: {len(got[i])} B "
            f"{'hybrid secp256k1+P-521+SHRINCS' if kind_of_pubkey(cos[i]) == KIND_HYBRID else 'SHRINCS'}"
            for i in used]
    if leaf_name == "A":
        holder_id = lock.key_id("holder")
        if not ctx.keystore.has(holder_id):
            raise LockError(f"holder key {holder_id} is not in {ctx.keystore.path}; if it is lost, the co-signers "
                            f"can recover through leaf B: stx multisig prepare {lock.name} --recovery")
        hsig, ctr = p2mr.sign_leaf(ctx.keystore, holder_id, tx, spent_outputs, 0, leaf, stateless=ctx.stateless,
                                   note=common.sig_note(lock, leaf_name, utxo))
        items.append(hsig)
        sigs.append("holder " + common.describe_sig(holder_id, hsig, ctr,
                                                    ctx.keystore.kind(holder_id) == KIND_HYBRID))
    labels = [o.get("to", "") for o in req.get("outputs", [])]
    return common.finish(ctx, lock, tx, utxo, leaf_name, items,
                         title=f"multisig spend of {lock.name} (leaf {leaf_name})", signatures=sigs, labels=labels,
                         extra={"cosigners_signed": [i + 1 for i in used], "threshold": f"{k} of {len(cos)}"},
                         warnings=warnings)


# ---------------------------------------------------------------------------
# verify (anyone)
# ---------------------------------------------------------------------------
def analyze_spend(tx, spent_outputs, input_index=0):
    """Name the leaf and the keys that signed a multisig input, and verify each non-empty signature."""
    stack = list(tx.wit.vtxinwit[input_index].scriptWitness.stack) if len(tx.wit.vtxinwit) > input_index else []
    if len(stack) < 2:
        raise LockError("input has no script-path witness")
    script, cb, items = bytes(stack[-2]), bytes(stack[-1]), [bytes(x) for x in stack[:-2]]
    shape = parse_leaf(script)
    if not shape:
        raise LockError("the spent leaf is not a multisig leaf")
    spk = bytes(spent_outputs[input_index].scriptPubKey)
    cb_ok = len(spk) == 34 and p2mr.verify_control_block(script, cb, spk[2:])
    leaf = leaf_info(script, cb)

    def ok(pk, sig):  # each key's sighash uses its own type byte as key_version
        return p2mr.verify_input_sig(pk, sig, tx, spent_outputs, input_index, leaf)
    cos, k = shape["cosigners"], shape["threshold"]
    holder_sig = None
    if shape["kind"] == "A":
        if not items:
            raise LockError("leaf A witness lacks the holder's signature")
        holder_sig = items.pop()
    if len(items) != len(cos):
        raise LockError(f"{len(items)} co-signer items for {len(cos)} keys")
    sig_of = dict(zip(range(len(cos)), reversed(items)))  # bottom item is co-signer n
    signed = {i + 1: ok(cos[i], s) for i, s in sig_of.items() if s}
    res = {
        "leaf": shape["kind"],
        "control_block_ok": cb_ok,
        "threshold": f"{k} of {len(cos)}",
        "cosigners_signed": sorted(signed),
        "all_signatures_valid": all(signed.values()) and (holder_sig is None or
                                                          ok(shape["holder"], holder_sig)),
        "count_matches_threshold": len(signed) == k,
    }
    if holder_sig is not None:
        res["holder_signed"] = ok(shape["holder"], holder_sig)
    if shape["kind"] == "B":
        res["recovery_blocks"] = shape["csv"]
        res["sequence_ok"] = tx.vin[input_index].nSequence == shape["csv"]
    return res


def _fetch_tx(ctx, txid):
    """A transaction by txid from the node, else the explorer; checked to hash to txid."""
    try:
        raw = ctx.node.getrawtransaction(txid, verbose=False)
        raw = raw if isinstance(raw, str) else raw["hex"]
    except Exception:  # noqa: BLE001  (node without the tx, or no node)
        raw = ctx.esplora.tx_hex(txid)
    tx = tx_from_hex(raw)
    if tx.txid_hex != txid:
        raise LockError(f"fetched transaction hashes to {tx.txid_hex}, not {txid}")
    return tx


def verify(ctx, txid):
    """Check a multisig spend from chain data alone; raises (with the report attached) if anything fails."""
    tx = _fetch_tx(ctx, txid)
    spent = []
    for vin in tx.vin:
        prev = _fetch_tx(ctx, f"{vin.prevout.hash:064x}")
        o = prev.vout[vin.prevout.n]
        spent.append(p2mr.spent_output(o.nValue, bytes(o.scriptPubKey)))
    result = {"title": f"multisig spend {txid}"}
    good = 0
    failures = []
    for i in range(len(tx.vin)):
        try:
            info = analyze_spend(tx, spent, i)
        except LockError as e:
            result[f"input {i}"] = f"not a multisig spend: {e}"
            continue
        result[f"input {i}"] = info
        checks = ["control_block_ok", "all_signatures_valid", "count_matches_threshold"]
        checks += ["sequence_ok"] if info["leaf"] == "B" else ["holder_signed"]
        bad = [c for c in checks if not info.get(c)]
        if bad:
            failures.append(f"input {i}: {', '.join(bad)}")
        else:
            good += 1
    result["title"] += ": VALID" if good and not failures else ": INVALID"
    result["links"] = {"tx": ctx.cfg.tx_url(txid)}
    if failures or not good:
        err = LockError("; ".join(failures) or "no multisig input in this transaction")
        err.result = result
        raise err
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def register(sub):
    m = sub.add_parser("multisig", help="holder AND k-of-n co-signers, all SHRINCS (PQSB multisig)",
                       description="A lock the holder spends only with k of n co-signers (leaf A); the co-signers "
                                   "alone can recover it after a delay (leaf B). Every key is SHRINCS.")
    ms = m.add_subparsers(dest="multisig_cmd", required=True)

    p = ms.add_parser("keygen", help="co-signer: make a SHRINCS key and a public KEY_ID.pub.json")
    p.add_argument("key_id")
    p.add_argument("--keystore", help="the co-signer's own keystore file, e.g. keys/cosigner-alice.json")
    p.add_argument("--out", help="public key file (default: LOCKS_DIR/KEY_ID.pub.json)")
    p.add_argument("--hybrid", action="store_true",
                   help="hybrid key (type 0x07): signatures are secp256k1 + P-521 + SHRINCS, all must verify")
    p.set_defaults(func=lambda ctx, a: keygen(ctx, a.key_id, ctx.keystore_at(a.keystore), a.out, a.hybrid))

    p = ms.add_parser("new", help="holder: make the lock and its public NAME.cosign.json")
    p.add_argument("name")
    p.add_argument("--cosigner", action="append", required=True, metavar="PUBHEX|PUBFILE.json",
                   help="a co-signer's 49-byte key (hex) or KEY_ID.pub.json; repeat, 1..16")
    p.add_argument("--threshold", type=int, required=True, metavar="K", help="co-signers needed (1..n)")
    p.add_argument("--holder-key", help="holder key id in the main keystore (default NAME-holder; made if missing)")
    p.add_argument("--recovery-blocks", type=int, default=common.DEFAULT_RECOVERY_BLOCKS,
                   help=f"leaf B delay (default {common.DEFAULT_RECOVERY_BLOCKS})")
    p.add_argument("--holder-hybrid", action="store_true",
                   help="make the holder key hybrid (type 0x07: secp256k1 + P-521 + SHRINCS)")
    p.add_argument("--recovery", choices=["cosigners", "holder", "key", "external"], default="cosigners",
                   help="who spends leaf B after the delay (default: k-of-n co-signers)")
    p.add_argument("--recovery-pubkey", metavar="PUBHEX|PUBFILE.json", help="with --recovery external")
    p.set_defaults(func=lambda ctx, a: new(ctx, a.name, a.cosigner, a.threshold, a.holder_key, a.recovery_blocks,
                                           a.holder_hybrid, a.recovery,
                                           parse_pubkey(a.recovery_pubkey)[1] if a.recovery_pubkey else None))

    p = ms.add_parser("join", help="co-signer: check a NAME.cosign.json and keep a lock file copy (for recovery)")
    p.add_argument("cosign_file")
    p.add_argument("--key", help="your key id, to check you are a co-signer")
    p.add_argument("--keystore")
    p.set_defaults(func=lambda ctx, a: join(ctx, a.cosign_file, a.key, ctx.keystore_at(a.keystore)))

    p = ms.add_parser("prepare", help="build the unsigned spend and write NAME.request.json for the co-signers")
    p.add_argument("name")
    p.add_argument("--to", action="append", metavar="ADDR[:SATS]", help="default: the rest goes to the P2MR wallet")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    g.add_argument("--fee", type=int, help="absolute fee in sats")
    p.add_argument("--outpoint", metavar="TXID:N")
    p.add_argument("--op-return-text", metavar="T")
    p.add_argument("--recovery", action="store_true", help="leaf B: co-signers only, after the recovery delay")
    p.add_argument("--out", help="request file (default: next to the lock file)")
    p.set_defaults(func=lambda ctx, a: prepare(ctx, a.name, to=a.to, fee_rate=a.fee_rate, fee=a.fee,
                                               outpoint=a.outpoint, op_return_text=a.op_return_text,
                                               recovery=a.recovery, out=a.out))

    p = ms.add_parser("recover", help="leaf B with one key (holder or recovery key) after the delay")
    p.add_argument("name")
    p.add_argument("--to", action="append", metavar="ADDR[:SATS]", help="default: the P2MR wallet")
    p.add_argument("--fee-rate", type=float, default=1.0)
    p.add_argument("--outpoint", metavar="TXID:N")
    p.set_defaults(func=lambda ctx, a: recover(ctx, a.name, to=a.to, fee_rate=a.fee_rate, outpoint=a.outpoint))

    p = ms.add_parser("cosign", help="co-signer: check a request yourself, apply your policy, sign")
    p.add_argument("request")
    p.add_argument("--key", required=True, metavar="KEY_ID")
    p.add_argument("--keystore", help="your keystore file")
    p.add_argument("--policy", metavar="POLICY.json", help="rules: " + ", ".join(POLICY_RULES))
    p.add_argument("--cosign-info", metavar="NAME.cosign.json", help="check the request is for this lock")
    p.add_argument("--yes", action="store_true", help="sign without asking")
    p.add_argument("--out", metavar="SIG.json")
    p.set_defaults(func=lambda ctx, a: cosign(ctx, a.request, a.key, ks=ctx.keystore_at(a.keystore),
                                              policy=a.policy, yes=a.yes, out=a.out, cosign_info=a.cosign_info))

    p = ms.add_parser("finalize", help="check co-signatures, add the holder's, broadcast")
    p.add_argument("name")
    p.add_argument("sigs", nargs="+", metavar="SIG.json")
    p.add_argument("--request", help="default: NAME.request.json next to the lock file")
    p.set_defaults(func=lambda ctx, a: finalize(ctx, a.name, a.sigs, a.request))

    p = ms.add_parser("verify", help="name the leaf and the keys that signed a confirmed or mempool spend")
    p.add_argument("txid")
    p.set_defaults(func=lambda ctx, a: verify(ctx, a.txid))

    p = ms.add_parser("status", help="same as `stx status NAME`")
    p.add_argument("name")
    p.set_defaults(func=lambda ctx, a: common.status(ctx, _load_multisig(ctx, a.name)))


__all__ = ["keygen", "new", "join", "prepare", "cosign", "finalize", "verify", "analyze_spend", "parse_leaf",
           "check_policy", "load_policy", "leaf_a", "leaf_b", "register"]
