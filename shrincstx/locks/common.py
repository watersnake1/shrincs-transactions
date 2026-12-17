"""Shared machinery for the three lock types: lock files, UTXO lookup, outputs, fees, sign/check/broadcast."""
import datetime
import json
import math
import os
from dataclasses import dataclass, field
from decimal import Decimal

from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import OP_CHECKSIG, OP_CHECKSEQUENCEVERIFY, OP_DROP, CScript

from .. import p2mr
from ..esplora import Esplora, EsploraError
from ..keystore import CounterMoved, Keystore, atomic_write_json
from ..node import Node, NodeError, btc
from ..config import BLOCK_SECONDS
from ..report import confirmation_hint

SEQUENCE_RBF = 0xfffffffd      # leaf A spends: final, opt-in RBF, no relative lock
DEFAULT_RECOVERY_BLOCKS = 576  # leaf B: ~1 day at 150 s blocks
DUST_LIMIT = 330               # sats, as for other 32-byte witness programs
MAX_CSV_BLOCKS = 0xffff        # BIP 68 block-based relative lock (type flag clear)


class LockError(RuntimeError):
    pass


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


@dataclass
class Ctx:
    """Everything a command needs; built once by the CLI from config and global flags."""
    cfg: object
    as_json: bool = False
    dry_run: bool = False
    stateless: bool = False
    broadcast_via: str = "node"
    node: Node = None
    esplora: Esplora = None
    keystore: Keystore = None

    def __post_init__(self):
        self.node = self.node or Node(self.cfg)
        self.esplora = self.esplora or Esplora(self.cfg)
        self.keystore = self.keystore or Keystore(self.cfg.keystore,
                                                  require_encrypted=getattr(self.cfg, "app", False))

    def keystore_at(self, path):
        """A different keystore file, e.g. one per co-signer when simulating separate parties."""
        return Keystore(path) if path else self.keystore


# ---------------------------------------------------------------------------
# Lock files: public description of a P2MR output (scripts, keys, address) plus
# its funding and spend history. Secrets never go here; they stay in the keystore.
# ---------------------------------------------------------------------------
def all_locks(cfg):
    """Every lock file in the locks directory (side files such as requests and records are skipped)."""
    out = []
    if os.path.isdir(cfg.locks_dir):
        for fn in sorted(os.listdir(cfg.locks_dir)):
            if fn.endswith(".json") and not fn.endswith((".request.json", ".attest.json", ".sig.json",
                                                          ".pub.json", ".cosign.json")):
                try:
                    out.append(Lock.load(cfg, os.path.join(cfg.locks_dir, fn)))
                except (LockError, KeyError, ValueError):
                    pass
    return out


class Lock:
    def __init__(self, path, data):
        self.path = path
        self.data = data
        self._tree = None

    @staticmethod
    def path_for(cfg, name):
        if name.endswith(".json") or os.sep in name:
            return os.path.abspath(name)
        return os.path.join(cfg.locks_dir, f"{name}.json")

    @classmethod
    def exists(cls, cfg, name):
        return os.path.exists(cls.path_for(cfg, name))

    @classmethod
    def create(cls, cfg, name, lock_type, leaves, *, keys, params, recovery_blocks):
        """leaves: [(leaf_name, script, role_description)] in tree order; A is the main path, B recovery."""
        path = cls.path_for(cfg, name)
        if os.path.exists(path):
            raise LockError(f"lock file exists: {path}")
        tree = p2mr.build_tree([(n, s) for n, s, _ in leaves])
        data = {
            "format": "shrincstx-lock",
            "version": 1,
            "type": lock_type,
            "name": os.path.splitext(os.path.basename(path))[0],
            "network": "shrincsnet-signet",
            "created": now(),
            "address": p2mr.address_of(tree),
            "scriptPubKey": bytes(tree.scriptPubKey).hex(),
            "merkle_root": tree.merkle_root.hex(),
            "leaf_order": [n for n, _, _ in leaves],
            "leaves": {
                n: {
                    "role": role,
                    "script": bytes(s).hex(),
                    "asm": p2mr.disasm(s),
                    "leaf_hash": tree.leaves[n].leaf_hash.hex(),
                    "control_block": p2mr.control_block(tree.leaves[n]).hex(),
                }
                for n, s, role in leaves
            },
            "keys": keys,
            "params": params,
            "recovery_blocks": recovery_blocks,
            "fundings": [],
            "spends": [],
        }
        lock = cls(path, data)
        lock.save()
        return lock

    @classmethod
    def load(cls, cfg, name):
        path = cls.path_for(cfg, name)
        if not os.path.exists(path):
            raise LockError(f"no lock file {path}")
        with open(path) as f:
            lock = cls(path, json.load(f))
        if p2mr.address_of(lock.tree) != lock.address:
            raise LockError(f"{path}: scripts do not match the recorded address")
        return lock

    def save(self):
        atomic_write_json(self.path, self.data, mode=0o644)

    @property
    def tree(self):
        if self._tree is None:
            self._tree = p2mr.build_tree(
                [(n, bytes.fromhex(self.data["leaves"][n]["script"])) for n in self.data["leaf_order"]])
        return self._tree

    @property
    def name(self):
        return self.data["name"]

    @property
    def type(self):
        return self.data["type"]

    @property
    def address(self):
        return self.data["address"]

    @property
    def spk(self):
        return bytes.fromhex(self.data["scriptPubKey"])

    @property
    def program(self):
        return bytes.fromhex(self.data["merkle_root"])

    def leaf(self, name):
        return self.tree.leaves[name]

    def key_id(self, role):
        return self.data["keys"][role]["id"]

    def record_funding(self, txid, vout, sats, source):
        if not any(f["txid"] == txid and f["vout"] == vout for f in self.data["fundings"]):
            self.data["fundings"].append({"txid": txid, "vout": vout, "sats": sats, "source": source, "at": now()})
            self.save()

    def record_spend(self, entry):
        self.data["spends"].append(entry)
        self.save()


# ---------------------------------------------------------------------------
# UTXOs and outputs
# ---------------------------------------------------------------------------
@dataclass
class Utxo:
    txid: str
    vout: int
    sats: int
    spk: bytes
    confirmations: int = 0
    lock: object = field(default=None, repr=False, compare=False)  # the lock whose address holds it

    @property
    def outpoint(self):
        return f"{self.txid}:{self.vout}"

    def as_spent_output(self):
        return p2mr.spent_output(self.sats, self.spk)


def _sats(value_btc):
    return int((Decimal(str(value_btc)) * 100_000_000).to_integral_value())


def find_utxo(ctx, lock, outpoint=None, min_confirmations=0):
    """The coin to spend: an explicit TXID:VOUT, else the largest unspent output at the lock's address
    with at least `min_confirmations` (falls back to the deepest coin so the caller can explain the wait)."""
    if outpoint:
        txid, vout = outpoint.rsplit(":", 1)
        out = ctx.node.gettxout(txid, int(vout))
        if not out:
            raise LockError(f"{outpoint} is unknown or already spent")
        if bytes.fromhex(out["scriptPubKey"]["hex"]) != lock.spk:
            raise LockError(f"{outpoint} does not pay to {lock.address}")
        return Utxo(txid, int(vout), _sats(out["value"]), lock.spk, int(out.get("confirmations", 0)))

    from ..chain import outpoints
    candidates = outpoints(ctx, lock.address, lock.spk)
    for f in lock.data["fundings"]:
        candidates.append((f["txid"], f["vout"]))
    best = deepest = None
    for txid, vout in dict.fromkeys(candidates):
        out = ctx.node.gettxout(txid, vout)  # authoritative: the local node's UTXO set + mempool
        if out and bytes.fromhex(out["scriptPubKey"]["hex"]) == lock.spk:
            u = Utxo(txid, vout, _sats(out["value"]), lock.spk, int(out.get("confirmations", 0)))
            if deepest is None or u.confirmations > deepest.confirmations:
                deepest = u
            if u.confirmations >= min_confirmations and (best is None or u.sats > best.sats):
                best = u
    best = best or deepest
    if best is None:
        raise LockError(f"no unspent output at {lock.address}; fund it first (shrincstx fund {lock.name} --sats N)")
    return best


@dataclass
class Payment:
    spk: bytes
    sats: int | None  # None = takes the remainder after fees
    label: str = ""


def parse_to(ctx, to_args):
    """--to ADDR[:SATS] ... -> [Payment]; at most one bare ADDR, which takes the remainder."""
    payments = []
    for arg in to_args or []:
        addr, _, amount = arg.partition(":")
        payments.append(Payment(ctx.node.address_spk(addr), int(amount) if amount else None, addr))
    if sum(p.sats is None for p in payments) > 1:
        raise LockError("only one --to may omit :SATS (it takes the remainder)")
    return payments


def op_return_output(data):
    """One OP_RETURN output carrying `data` as a single push (value 0)."""
    from test_framework.script import OP_RETURN
    return CTxOut(0, CScript([OP_RETURN, bytes(data)]))


def wallet_lock(ctx):
    """The P2MR wallet lock that custodies this user's coins (created by `stx wallet init`)."""
    try:
        return Lock.load(ctx.cfg, ctx.cfg.p2mr_wallet)
    except LockError:
        raise LockError("no P2MR wallet yet: run `stx wallet init` (all coins are kept in a P2MR output)") from None


def default_sweep(ctx):
    """Change and leftovers go to the user's P2MR wallet, so every coin we custody stays quantum-safe."""
    w = wallet_lock(ctx)
    return Payment(w.spk, None, f"{w.address} (P2MR wallet)")


def is_p2mr_spk(spk):
    spk = bytes(spk)
    return len(spk) == 34 and spk[0] == 0x52 and spk[1] == 0x20  # OP_2 <32-byte Merkle root>


def require_p2mr(spk, what):
    """Refuse a non-P2MR destination for coins we keep custody of (change), since only P2MR is quantum-safe here."""
    if not is_p2mr_spk(spk):
        raise LockError(f"{what} must be a P2MR (tb1z…) address: coins this tool holds stay in quantum-safe outputs")


# ---------------------------------------------------------------------------
# Building, fee sizing, signing, checking, broadcasting
# ---------------------------------------------------------------------------
def make_tx(utxos, outputs, sequence):
    tx = CTransaction()
    tx.version = 2  # BIP 68 relative locks (CSV) need version >= 2
    tx.vin = [CTxIn(COutPoint(int(u.txid, 16), u.vout), nSequence=sequence) for u in utxos]
    tx.vout = list(outputs)
    tx.nLockTime = 0
    return tx


def vsize_with_witness(tx, witness_sizes_per_input):
    """vsize of tx once each input's witness has stack items of the given byte sizes."""
    t = CTransaction(tx)
    t.wit.vtxinwit = []
    for sizes in witness_sizes_per_input:
        w = CTxInWitness()
        w.scriptWitness.stack = [b"\x00" * n for n in sizes]
        t.wit.vtxinwit.append(w)
    return t.get_vsize()


def fee_for(vsize, fee_rate):
    return math.ceil(vsize * float(fee_rate))


def remainder_target(ctx, payments, sweep=None):
    """Where the remainder goes: a bare --to ADDR if given, else `sweep`, else a new funder-wallet address."""
    if any(p.sats is None for p in payments):
        if sweep is not None:
            raise LockError(f"a --to without :SATS and the change output ({sweep.label}) both want the "
                            "remainder; give every --to an amount")
        return None
    return sweep if sweep is not None else default_sweep(ctx)


def build_outputs(utxo_sats, payments, trailing, sweep, *, fee):
    """Payments (in order), then the sweep/change output with the remainder, then trailing outputs (OP_RETURN)."""
    if sweep is not None and any(p.sats is None for p in payments):
        # Two outputs claiming the remainder would silently drop one of them (e.g. attest's change).
        raise LockError(f"a --to without :SATS and the change output ({sweep.label}) both want the remainder")
    fixed = sum(p.sats for p in payments if p.sats is not None)
    remainder = utxo_sats - fixed - fee - sum(o.nValue for o in trailing)
    outs, labels = [], []
    sweep_used = False
    for p in payments:
        if p.sats is None:
            outs.append(CTxOut(remainder, CScript(p.spk)))
            sweep_used = True
        else:
            outs.append(CTxOut(p.sats, CScript(p.spk)))
        labels.append(p.label)
    if not sweep_used and sweep is not None:
        outs.append(CTxOut(remainder, CScript(sweep.spk)))
        labels.append(sweep.label)
        sweep_used = True
    if not sweep_used and remainder > 0:
        raise LockError(f"{remainder} sats would go to fees; add a bare --to ADDR for the remainder")
    if sweep_used and remainder < DUST_LIMIT:
        raise LockError(f"remainder {remainder} sats is below dust ({DUST_LIMIT}); input {utxo_sats}, fee {fee}")
    for o in trailing:
        outs.append(o)
        labels.append("OP_RETURN" if bytes(o.scriptPubKey)[:1] == b"\x6a" else "")
    return outs, labels


def plan_tx(utxo, payments, trailing, sweep, sequence, witness_sizes, *, fee_rate=1.0, fee=None):
    """Size the fee for the final witness shape, then lay out outputs. Returns (tx, fee, labels)."""
    if fee is None:
        draft, _ = build_outputs(utxo.sats, payments, trailing, sweep, fee=0)
        fee = fee_for(vsize_with_witness(make_tx([utxo], draft, sequence), [witness_sizes]), fee_rate)
    outs, labels = build_outputs(utxo.sats, payments, trailing, sweep, fee=fee)
    return make_tx([utxo], outs, sequence), fee, labels


def leaf_witness_sizes(lock, leaf_name, item_sizes):
    """Witness item sizes for a leaf spend: the given stack items, then the leaf script and control block."""
    leaf = lock.leaf(leaf_name)
    return list(item_sizes) + [len(leaf.script), len(p2mr.control_block(leaf))]


def finish(ctx, lock, tx, utxo, leaf_name, stack_items, **kw):
    """Attach the witness, check it locally and with the node, broadcast unless --dry-run, record, report.

    stack_items are the leaf script's inputs, bottom first; the script and control block are appended here."""
    return finish_multi(ctx, lock, tx, [utxo], leaf_name, [stack_items], **kw)


def finish_multi(ctx, lock, tx, utxos, leaf_name, stacks, *, title, signatures=(), labels=(), extra=None,
                 warnings=(), input_locks=None):
    """finish() for a transaction whose inputs all spend through the same leaf name: of `lock`, or of
    input_locks[i] for input i (the addresses of one wallet share their leaf A but not their trees)."""
    input_locks = list(input_locks or [lock] * len(stacks))
    tx.wit.vtxinwit = []
    for lk, stack_items in zip(input_locks, stacks):
        leaf = lk.leaf(leaf_name)
        cb = p2mr.control_block(leaf)
        # The node recomputes this too; checking first gives a clear error instead of a policy reject.
        if not p2mr.verify_control_block(leaf.script, cb, lk.program):
            raise LockError(f"control block does not commit to {lk.name}'s Merkle root")
        w = CTxInWitness()
        w.scriptWitness.stack = [bytes(x) for x in stack_items] + [bytes(leaf.script), cb]
        tx.wit.vtxinwit.append(w)
    tx_hex = tx.serialize().hex()
    broadcast = check_and_broadcast(ctx, tx)

    fee = sum(u.sats for u in utxos) - sum(o.nValue for o in tx.vout)
    wit = [w.scriptWitness.stack for w in tx.wit.vtxinwit]
    result = {
        "title": title,
        "lock": f"{lock.name} ({lock.type})",
        "address": lock.address,
        "spent": ", ".join(f"{u.outpoint} ({u.sats} sats)" for u in utxos),
        "leaf": f"{leaf_name}: {lock.data['leaves'][leaf_name]['role']}",
        "leaf_script": lock.data["leaves"][leaf_name]["asm"],
        "witness_items": ([f"{len(x)}B" for x in wit[0]] if len(wit) == 1 else
                          [f"input {i}: " + ", ".join(f"{len(x)}B" for x in st) for i, st in enumerate(wit)]),
        "signatures": list(signatures),
        "outputs": [f"#{i} {o.nValue} sats -> {lbl or bytes(o.scriptPubKey).hex()}" for i, (o, lbl) in
                    enumerate(zip(tx.vout, list(labels) + [""] * len(tx.vout)))],
        "txid": tx.txid_hex,
        "wtxid": tx.wtxid_hex,
        "size": f"{len(tx.serialize())} B, weight {tx.get_weight()} WU, vsize {tx.get_vsize()} vB",
        "fee": f"{fee} sats ({fee / tx.get_vsize():.2f} sat/vB)",
        "node_check": "testmempoolaccept: allowed",
        "broadcast": ("yes, via " + ctx.broadcast_via) if broadcast else "NO (--dry-run)",
    }
    if extra:
        result.update(extra)
    result["links"] = {"tx": ctx.cfg.tx_url(tx.txid_hex), "lock_address": ctx.cfg.address_url(lock.address)}
    result["tx_hex"] = tx_hex
    result["show_hex"] = ctx.dry_run
    result["warnings"] = list(warnings)
    if broadcast:
        result["next"] = [confirmation_hint()]
    else:
        result["warnings"].append("not broadcast; any SHRINCS counters used to sign are still spent")

    lock.record_spend({
        "txid": tx.txid_hex, "leaf": leaf_name, "outpoint": ", ".join(u.outpoint for u in utxos),
        "broadcast": broadcast, "at": now(), "fee": fee, "signatures": list(signatures),
    })
    if broadcast:
        record_outputs(ctx, tx, lock)
    return result


def check_and_broadcast(ctx, tx):
    """testmempoolaccept, then broadcast unless --dry-run. Returns whether it was broadcast."""
    tx_hex = tx.serialize().hex()
    accept = ctx.node.testmempoolaccept(tx_hex)
    if not accept.get("allowed"):
        raise LockError(f"node rejects the transaction: {accept.get('reject-reason')} "
                        f"{accept.get('reject-details', '')}".strip())
    if ctx.dry_run:
        return False
    if ctx.broadcast_via == "esplora":
        txid = ctx.esplora.broadcast(tx_hex)
    else:
        txid = ctx.node.sendrawtransaction(tx_hex)
    if txid != tx.txid_hex:
        raise LockError(f"broadcast returned {txid}, expected {tx.txid_hex}")
    return True


WALLET_TYPES = ("p2mr-wallet", "p2mr-wallet-addr")


def record_outputs(ctx, tx, *locks):
    """Note outputs of a broadcast tx that pay to known locks: these, and every P2MR wallet address we hold."""
    targets = {bytes(lk.spk): lk for lk in locks}
    for lk in all_locks(ctx.cfg):
        if lk.type in WALLET_TYPES:
            targets.setdefault(bytes(lk.spk), lk)
    for i, o in enumerate(tx.vout):
        lk = targets.get(bytes(o.scriptPubKey))
        if lk is not None:
            lk.record_funding(tx.txid_hex, i, o.nValue, "change" if lk.type in WALLET_TYPES else f"funded by {tx.txid_hex[:16]}…")


def sig_note(lock, leaf_name, utxo):
    return f"{lock.type}:{lock.name} leaf {leaf_name} spending {utxo.outpoint}"


def describe_sig(key_id, sig, ctr, hybrid=False):
    mode = f"stateful counter {ctr}" if ctr is not None else "stateless"
    scheme = "hybrid secp256k1+P-521+SHRINCS" if hybrid else "SHRINCS"
    return f"{key_id}: {len(sig)} B {scheme} ({mode})"


def spend_single(ctx, lock, *, leaf_name, signer_key_id, extra_items=(), payments=(), trailing=(), sweep=None,
                 sequence=SEQUENCE_RBF, fee_rate=1.0, fee=None, outpoint=None, utxo=None, title, extra=None,
                 warnings=(), keystore=None):
    """Spend a lock through a leaf that needs at most one SHRINCS signature.

    Witness stack (bottom first): [signature,] *extra_items, then script and control block,
    so extra_items[-1] is on top when the leaf script starts (e.g. the password)."""
    ks = keystore or ctx.keystore
    utxo = utxo or find_utxo(ctx, lock, outpoint)
    sweep = remainder_target(ctx, list(payments), sweep)
    sigs, items = [], []
    for attempt in range(3):
        # The fee is sized for the signature of the counter we expect to use; signing refuses
        # (without reserving anything) if another process used that counter meanwhile, and we re-plan.
        planned = (None if ctx.stateless else ks.next_counter(signer_key_id)) if signer_key_id else None
        sig_size = [ks.expected_sig_size(signer_key_id, ctx.stateless)] if signer_key_id else []
        sizes = leaf_witness_sizes(lock, leaf_name, sig_size + [len(x) for x in extra_items])
        tx, fee_paid, labels = plan_tx(utxo, list(payments), list(trailing), sweep, sequence, sizes,
                                       fee_rate=fee_rate, fee=fee)
        if not signer_key_id:
            break
        try:
            # Signature hash: BIP 341/342 script path, key_version 0x01 (SHRINCS), SIGHASH_ALL,
            # so it commits to every input amount/script and every output of this transaction.
            sig, ctr = p2mr.sign_leaf(ks, signer_key_id, tx, [utxo.as_spent_output()], 0, lock.leaf(leaf_name),
                                      stateless=ctx.stateless, note=sig_note(lock, leaf_name, utxo),
                                      expect_counter=planned)
        except CounterMoved:
            if attempt == 2:
                raise
            continue
        items.append(sig)
        sigs.append(describe_sig(signer_key_id, sig, ctr, ks.kind(signer_key_id) == "hybrid"))
        break
    items.extend(extra_items)
    return finish(ctx, lock, tx, utxo, leaf_name, items, title=title, signatures=sigs, labels=labels,
                  extra=extra, warnings=warnings)


def recovery_check(lock, utxo):
    """Leaf B needs the coin to be `recovery_blocks` deep (BIP 68); explain how long to wait if not."""
    need = lock.data["recovery_blocks"]
    if utxo.confirmations < need:
        raise LockError(f"leaf B unlocks after {need} confirmations; {utxo.outpoint} has {utxo.confirmations} "
                        f"(about {(need - utxo.confirmations) * BLOCK_SECONDS // 60} more minutes)")


# ---------------------------------------------------------------------------
# Generic commands shared by every lock type
# ---------------------------------------------------------------------------
def status(ctx, lock):
    utxos = []
    if getattr(ctx.cfg, "use_explorer", True):
        try:
            for u in ctx.esplora.utxos(lock.address):
                conf = u["status"].get("block_height")
                utxos.append(f"{u['txid']}:{u['vout']} {u['value']} sats "
                             f"({'confirmed at ' + str(conf) if conf else 'unconfirmed'})")
        except EsploraError as e:
            utxos.append(f"(explorer unavailable: {e})")
    else:
        from ..chain import outpoints
        cands = outpoints(ctx, lock.address, lock.spk) + [(f["txid"], f["vout"]) for f in lock.data["fundings"]
                                                         if f["vout"] is not None]
        for txid, vout in dict.fromkeys(cands):
            out = ctx.node.gettxout(txid, vout)
            if out and bytes.fromhex(out["scriptPubKey"]["hex"]) == lock.spk:
                n = int(out.get("confirmations", 0))
                utxos.append(f"{txid}:{vout} {_sats(out['value'])} sats "
                             f"({str(n) + ' confirmation(s)' if n else 'unconfirmed'})")
    return {
        "title": f"lock {lock.name}",
        "type": lock.type,
        "address": lock.address,
        "leaves": {n: f"{v['role']}: {v['asm']}" for n, v in lock.data["leaves"].items()},
        "keys": {r: k["id"] for r, k in lock.data["keys"].items()},
        "recovery_blocks": lock.data["recovery_blocks"],
        "unspent": utxos,
        "spends": [f"{s['txid']} leaf {s['leaf']} {'broadcast' if s['broadcast'] else 'not broadcast'}"
                   for s in lock.data["spends"]],
        "links": {"lock_address": ctx.cfg.address_url(lock.address)},
    }


def parse_delay(text):
    """A recovery delay in blocks: "576", "576 blocks", "12h", "4d", "2w" (150-second blocks, rounded up)."""
    t = str(text).strip().lower().replace(" ", "").replace("blocks", "").replace("block", "")
    if not t:
        raise LockError("give a delay: blocks (576), hours (12h), days (4d) or weeks (2w)")
    unit = {"h": 3600, "d": 86400, "w": 7 * 86400}.get(t[-1])
    try:
        n = float(t[:-1]) if unit else int(t)
    except ValueError:
        raise LockError(f"delay {text!r}: blocks (576), hours (12h), days (4d) or weeks (2w)") from None
    blocks = int(-(-n * unit // BLOCK_SECONDS)) if unit else n
    if not 1 <= blocks <= MAX_CSV_BLOCKS:
        raise LockError(f"delay {text!r} is {blocks} blocks; it must be 1..{MAX_CSV_BLOCKS} "
                        f"(about {MAX_CSV_BLOCKS * BLOCK_SECONDS // 86400} days)")
    return blocks


def describe_delay(blocks):
    secs = blocks * BLOCK_SECONDS
    approx = f"{secs / 86400:.1f} days" if secs >= 86400 else f"{secs / 3600:.1f} hours"
    return f"{blocks} blocks (about {approx})"


def recovery_leaf(csv_blocks, key_check_ops):
    """Leaf B: `<csv> OP_CHECKSEQUENCEVERIFY OP_DROP`, then the given key-check ops (a list for CScript)."""
    from test_framework.script import OP_CHECKSEQUENCEVERIFY, OP_DROP
    if not 1 <= csv_blocks <= MAX_CSV_BLOCKS:
        raise LockError(f"--recovery-blocks must be 1..{MAX_CSV_BLOCKS}")
    return CScript([csv_blocks, OP_CHECKSEQUENCEVERIFY, OP_DROP, *key_check_ops])


def parse_single_recovery(script):
    """(csv blocks, key) of a leaf `<csv> OP_CHECKSEQUENCEVERIFY OP_DROP <key> OP_CHECKSIG`, else None."""
    try:
        items = [(op, data) for op, data, _ in CScript(bytes(script)).raw_iter()]
    except Exception:  # noqa: BLE001
        return None
    if len(items) != 5 or items[1][0] != OP_CHECKSEQUENCEVERIFY or items[2][0] != OP_DROP \
            or items[3][1] is None or items[4][0] != OP_CHECKSIG:
        return None
    op, data = items[0]
    if data is not None:
        csv = int.from_bytes(data, "little") if data and len(data) <= 3 and not data[-1] & 0x80 else None
    else:
        csv = op - 0x50 if 0x51 <= op <= 0x60 else None
    return (csv, bytes(items[3][1])) if csv else None


# Who can spend a lock's leaf B (the recovery leaf) after the delay.
RECOVERY_CHOICES = {
    "owner": "the owner key (the lock's own key)",
    "key": "a separate new recovery key in this keystore",
    "external": "an outside key (its holder recovers; this wallet cannot)",
    "holder": "the holder key alone",
    "cosigners": "k-of-n co-signers, without the holder",
}


def recovery_key(ks, lock_name, who, *, own_pk, pubkey=None, kind="shrincs"):
    """(leaf B public key, keys-record or None) for a single-key recovery leaf.
    who: "owner"/"holder" (own_pk), "key" (new keystore key <lock>-recovery), "external" (pubkey bytes)."""
    if who in ("owner", "holder"):
        return own_pk, None
    if who == "key":
        kid = f"{lock_name}-recovery"
        if ks.has(kid):
            raise LockError(f"key {kid!r} already exists")
        pk = ensure_key(ks, kid, kind)
        return pk, key_record(ks, kid)
    if who == "external":
        from ..keystore import kind_of_pubkey
        if not pubkey or kind_of_pubkey(pubkey) is None:
            raise LockError("an outside recovery key: a typed SHRINCS (49 B) or hybrid (147 B) public key")
        return bytes(pubkey), {"id": None, "pubkey": bytes(pubkey).hex(), "external": True}
    raise LockError(f"unknown recovery choice {who!r}")


def recovery_signer(lock, default_role):
    """Key id that signs a single-key leaf B: the lock's "recovery" key, else `default_role`'s key.
    Raises if leaf B belongs to an outside key."""
    rec = lock.data["keys"].get("recovery")
    if rec is None:
        return lock.key_id(default_role)
    if rec.get("external") or not rec.get("id"):
        raise LockError(f"{lock.name}'s recovery leaf belongs to an outside key "
                        f"({rec['pubkey'][2:18]}…): its holder spends it, not this wallet")
    return rec["id"]


def key_record(ks, key_id):
    return {"id": key_id, "pubkey": ks.pubkey(key_id).hex()}


def ensure_key(ks, key_id, kind="shrincs", path=None):
    """Use an existing keystore key, or make it (kind "shrincs" = type 0x01, "hybrid" = type 0x07).
    path: derive it from the keystore's recovery phrase (only the default wallet's keys; see seed.py)."""
    if not ks.has(key_id):
        ks.new_key(key_id, kind=kind, path=path)
    return ks.pubkey(key_id)


def describe_key(pk):
    """'shrincs:0123…' or 'hybrid(SHRINCS+P-521+secp256k1):0123…' for a typed 0xc2 key."""
    from ..keystore import KIND_HYBRID, kind_of_pubkey
    label = "hybrid(SHRINCS+P-521+secp256k1)" if kind_of_pubkey(pk) == KIND_HYBRID else "shrincs"
    return f"{label}:{bytes(pk)[1:9].hex()}…"
