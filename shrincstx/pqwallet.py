"""The P2MR wallet: where this tool keeps the user's coins, in a quantum-safe P2MR output.

    leaf A:  <wallet key> OP_CHECKSIG                                     everyday spends (stateful SHRINCS)
    leaf B:  <N> OP_CHECKSEQUENCEVERIFY OP_DROP <backup key> OP_CHECKSIG  recovery with a separate key

Faucet claims pay this address directly; `stx fund` pays locks from it; every change or leftover
output of every command returns to it. bitcoind's wallet is only a bridge: `wallet sweep` (and
`wallet init`) move anything it holds into P2MR, since its own outputs are classical (tb1p/tb1q).

Named wallets: `wallet new NAME` makes another wallet with its own keys (locks/NAME.json); `-W NAME`
points any wallet command at it. SHRINCSNET_P2MR_WALLET names the default one ("wallet").

More addresses: `wallet new-address` adds a receive address to a wallet without a new key. Address #i
is the same two leaves plus a third that is never spent,

    leaf C:  OP_RETURN <16-byte nonce>     nonce = SHA256(tag || main key seed || i)[:16]

which changes the Merkle root (so the address) and nothing else: leaf A keeps a 33-byte control block,
the wallet key's counters are shared, and the keystore alone still re-derives every address. The nonce
comes from the secret seed, so nobody can link the addresses before a spend reveals the shared key."""
import dataclasses
import hashlib
import os
import re

from test_framework.messages import tx_from_hex
from test_framework.script import OP_CHECKSIG, OP_RETURN, CScript

from . import p2mr, report
from .chain import outpoints
from .esplora import EsploraError
from .keystore import CounterMoved, KIND_HYBRID, STATELESS_SIG_SIZE, HYBRID_CLASSICAL_SIG_SIZE, max_counter, \
    stateful_sig_size
from .locks import common
from .locks.common import Lock, LockError, Payment
from .node import NodeError

LOCK_TYPE = "p2mr-wallet"
ADDR_TYPE = "p2mr-wallet-addr"  # an extra receive address of a wallet (same keys, leaf C nonce)
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
ROTATE_WARN_LEFT = 10  # warn when the wallet key has this many stateful signatures left
SWEEP_BATCH = 25       # coins per rotation transaction, keeping each well under the standard weight limit


def counters_left(ks, key_id):
    """Stateful signatures the key can still make (0 = stateless only)."""
    e = ks.entry(key_id)
    return max(0, max_counter(tuple(e["structure"])) + 1 - e["next_counter"])


def rotate_hint(left):
    if left == 0:
        return "the wallet key's stateful counters are used up; it signs statelessly (5.8 kB): stx wallet rotate"
    return f"the wallet key has {left} stateful signature(s) left: stx wallet rotate moves coins to a fresh key"


def init(ctx, *, hybrid=False, recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS):
    """Create the P2MR wallet lock (idempotent). Returns (lock, created)."""
    name = ctx.cfg.p2mr_wallet
    if os.path.exists(Lock.path_for(ctx.cfg, name)):
        return common.wallet_lock(ctx), False
    kind = KIND_HYBRID if hybrid else "shrincs"
    return _create(ctx, name, f"{name}-main", f"{name}-backup", kind, recovery_blocks, generation=1), True


def wallet_leaves(main_pk, backup_pk, recovery_blocks):
    """The two leaves of a P2MR wallet (also used to find a restored wallet's addresses)."""
    return [
        ("A", CScript([main_pk, OP_CHECKSIG]), "wallet key"),
        ("B", common.recovery_leaf(recovery_blocks, [backup_pk, OP_CHECKSIG]),
         f"backup key after {recovery_blocks} blocks"),
    ]


def address_leaf(nonce, index):
    return ("C", CScript([OP_RETURN, nonce]), f"address #{index} nonce (never spent)")


def address_nonce_from_seed(seed, index):
    return hashlib.sha256(b"shrincstx/p2mr-wallet-address" + seed + index.to_bytes(4, "big")).digest()[:16]


def _derived(ctx, lock_name, role, generation):
    """The default wallet's keys derive from the recovery phrase (seed.wallet_path); others are random."""
    from . import seed
    base = ctx.cfg.p2mr_wallet
    if lock_name not in (base, f"{base}.next") or not ctx.keystore.has_master():
        return None
    return seed.wallet_path(generation, role)


def _create(ctx, lock_name, main_id, backup_id, kind, recovery_blocks, generation):
    ks = ctx.keystore
    main_pk = common.ensure_key(ks, main_id, kind, path=_derived(ctx, lock_name, "main", generation))
    backup_pk = common.ensure_key(ks, backup_id, kind, path=_derived(ctx, lock_name, "backup", generation))
    leaves = wallet_leaves(main_pk, backup_pk, recovery_blocks)
    return Lock.create(ctx.cfg, lock_name, LOCK_TYPE, leaves,
                       keys={"main": common.key_record(ks, main_id), "backup": common.key_record(ks, backup_id)},
                       params={"generation": generation}, recovery_blocks=recovery_blocks)


# ---------------------------------------------------------------------------
# Named wallets and extra addresses
# ---------------------------------------------------------------------------
def ctx_for(ctx, name):
    """ctx with `name` as its P2MR wallet: every wallet function then acts on that wallet."""
    if not name or name == ctx.cfg.p2mr_wallet:
        return ctx
    return dataclasses.replace(ctx, cfg=dataclasses.replace(ctx.cfg, p2mr_wallet=name))


def is_active_wallet(lk):
    """A wallet in use: not a retired generation (<name>.genN) and not a prepared rotation (<name>.next)."""
    return (lk.type == LOCK_TYPE and not lk.data["params"].get("retired")
            and not lk.name.endswith(".next") and ".gen" not in lk.name)


def wallets(ctx, locks=None):
    """Every wallet in use, the default one first."""
    found = [lk for lk in (locks if locks is not None else common.all_locks(ctx.cfg)) if is_active_wallet(lk)]
    return sorted(found, key=lambda lk: (lk.name != ctx.cfg.p2mr_wallet, lk.name))


def create_wallet(ctx, name, *, hybrid=False, recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS):
    """A new named P2MR wallet with its own main and backup keys (locks/NAME.json, keys NAME-main/-backup)."""
    if not NAME_RE.match(name or "") or ".gen" in name or name.endswith(".next"):
        raise LockError("a wallet name is a letter, then up to 31 letters, digits, '-' or '_'")
    if Lock.exists(ctx.cfg, name):
        raise LockError(f"a lock or wallet named {name!r} exists already ({Lock.path_for(ctx.cfg, name)})")
    ks = ctx.keystore
    for kid in (f"{name}-main", f"{name}-backup"):
        if ks.has(kid):
            raise LockError(f"key {kid!r} is already in the keystore; choose another wallet name")
    kind = KIND_HYBRID if hybrid else "shrincs"
    lock = _create(ctx, name, f"{name}-main", f"{name}-backup", kind, recovery_blocks, generation=1)
    return {
        "title": f"new P2MR wallet ({name})",
        "address": lock.address,
        "keys": {"main (leaf A)": f"{lock.key_id('main')} ({common.describe_key(ks.pubkey(lock.key_id('main')))}), "
                                  f"{counters_left(ks, lock.key_id('main'))} stateful signatures",
                 "backup (leaf B)": f"{lock.key_id('backup')}, after {recovery_blocks} blocks"},
        "lock_file": lock.path,
        "links": {"address": ctx.cfg.address_url(lock.address)},
        "next": [f"use it with -W {name}, e.g. stx -W {name} wallet balance",
                 "back up the keystore now: these keys come from fresh randomness"],
    }


def _address_nonce(ks, key_id, index):
    return address_nonce_from_seed(bytes.fromhex(ks.secret_field(key_id, "seed")), index)


def addresses(ctx, lock, locks=None):
    """The wallet's main lock, then its extra address locks (same main key) by index."""
    main = lock.key_id("main")
    extra = [lk for lk in (locks if locks is not None else common.all_locks(ctx.cfg))
             if lk.type == ADDR_TYPE and lk.key_id("main") == main]
    return [lock] + sorted(extra, key=lambda lk: lk.data["params"]["index"])


def new_address(ctx, lock=None, label=""):
    """Add receive address #i to a wallet: leaves A and B as the wallet's, plus leaf C's nonce."""
    lock = lock or common.wallet_lock(ctx)
    if lock.type != LOCK_TYPE:
        raise LockError(f"{lock.name} is not a P2MR wallet")
    ks = ctx.keystore
    index = max([lk.data["params"]["index"] for lk in addresses(ctx, lock)[1:]], default=0) + 1
    rb = lock.data["recovery_blocks"]
    leaves = [(n, bytes.fromhex(lock.data["leaves"][n]["script"]), lock.data["leaves"][n]["role"]) for n in ("A", "B")]
    leaves.append(address_leaf(_address_nonce(ks, lock.key_id("main"), index), index))
    addr = Lock.create(ctx.cfg, f"{lock.name}.addr{index}", ADDR_TYPE, leaves,
                       keys=dict(lock.data["keys"]), recovery_blocks=rb,
                       params={"wallet": lock.name, "index": index, "label": label,
                               "generation": lock.data["params"].get("generation", 1)})
    return {
        "title": f"new address #{index} of P2MR wallet ({lock.name})",
        "address": addr.address,
        "label": label or "(none)",
        "spends_with": f"the wallet's key {lock.key_id('main')} (leaf A), backup {lock.key_id('backup')} "
                       f"after {rb} blocks (leaf B)",
        "lock_file": addr.path,
        "links": {"address": ctx.cfg.address_url(addr.address)},
    }


def _fetch_tx(ctx, txid):
    try:
        raw = ctx.node.getrawtransaction(txid, verbose=False)
        return tx_from_hex(raw if isinstance(raw, str) else raw["hex"])
    except (NodeError, AttributeError):
        pass
    try:
        return tx_from_hex(ctx.esplora.tx_hex(txid))
    except (EsploraError, AttributeError):
        return None


def record_incoming(ctx, txid, source, lock=None):
    """Note the outputs of `txid` that pay the wallet; if the tx isn't visible yet, keep it pending."""
    lock = lock or common.wallet_lock(ctx)
    tx = _fetch_tx(ctx, txid)
    if tx is None:
        lock.record_funding(txid, None, None, source + " (pending)")
        return []
    found = []
    for i, o in enumerate(tx.vout):
        if bytes(o.scriptPubKey) == lock.spk:
            lock.record_funding(txid, i, o.nValue, source)
            found.append((i, o.nValue))
    lock.data["fundings"] = [f for f in lock.data["fundings"] if not (f["txid"] == txid and f["vout"] is None)]
    lock.save()
    return found


def utxos(ctx, lock=None):
    """Unspent coins at every address of a wallet, largest first: the explorer's view plus recorded
    fundings, each checked with the node. Each coin's .lock is the address lock it pays."""
    lock = lock or common.wallet_lock(ctx)
    coins = []
    for lk in (addresses(ctx, lock) if lock.type == LOCK_TYPE else [lock]):
        for f in [f for f in lk.data["fundings"] if f["vout"] is None]:
            record_incoming(ctx, f["txid"], f["source"].replace(" (pending)", ""), lk)
        candidates = outpoints(ctx, lk.address, lk.spk)
        candidates += [(f["txid"], f["vout"]) for f in lk.data["fundings"] if f["vout"] is not None]
        for txid, vout in dict.fromkeys(candidates):
            out = ctx.node.gettxout(txid, vout)
            if out and bytes.fromhex(out["scriptPubKey"]["hex"]) == lk.spk:
                coins.append(common.Utxo(txid, vout, common._sats(out["value"]), lk.spk,
                                         int(out.get("confirmations", 0)), lock=lk))
    return sorted(coins, key=lambda u: u.sats, reverse=True)


def _sig_sizes(ks, key_id, n, stateless, slack=0):
    """Signature sizes (with hash type) for the next n signatures of a key: counters next, next+1, ...
    slack: size them as if that many other signatures came first (for a PSBT signed later)."""
    e = ks.entry(key_id)
    extra = HYBRID_CLASSICAL_SIG_SIZE if e.get("kind") == KIND_HYBRID else 0
    start, top = e["next_counter"] + slack, max_counter(tuple(e["structure"]))
    counters = [None if stateless or start + i > top else start + i for i in range(n)]
    sizes = [extra + 1 + (STATELESS_SIG_SIZE if c is None else stateful_sig_size(c, tuple(e["structure"])))
             for c in counters]
    return counters, sizes


def plan_pay(ctx, payments, *, trailing=(), fee_rate=1.0, lock=None, coins=None, change=None, counter_slack=0):
    """Choose coins and lay out an unsigned payment from the P2MR wallet (leaf A). Nothing is signed.

    Coins are chosen largest first, so most payments spend one coin and use one SHRINCS counter.
    With `coins` given, every one of them is spent and `change` (default: the wallet) takes the rest:
    that is how rotation moves a whole wallet. The fee is sized for the counters the key will use next
    (plus counter_slack: stateful signatures grow 16 B per counter)."""
    lock = lock or common.wallet_lock(ctx)
    ks, key_id = ctx.keystore, lock.key_id("main")
    if any(p.sats is None for p in payments):
        raise LockError("give every --to an amount (ADDR:SATS); the change returns to the P2MR wallet")
    take_all = coins is not None
    coins = coins if take_all else utxos(ctx, lock)
    if not coins:
        raise LockError(f"the P2MR wallet {lock.address} has no coins: stx faucet (pays it directly), "
                        "or stx wallet sweep if bitcoind's wallet holds some")
    need = sum(p.sats for p in payments) + sum(o.nValue for o in trailing)
    change = change or Payment(lock.spk, None, f"{lock.address} (P2MR wallet change)")
    def leaf_sizes(coin):
        leaf = (coin.lock or lock).leaf("A")
        return len(leaf.script), len(p2mr.control_block(leaf))
    chosen = []
    for coin in coins:
        chosen.append(coin)
        counters, sizes = _sig_sizes(ks, key_id, len(chosen), ctx.stateless, counter_slack)
        draft, _ = common.build_outputs(sum(u.sats for u in chosen) + 10**15, payments, trailing, change, fee=0)
        tx = common.make_tx(chosen, draft, common.SEQUENCE_RBF)
        fee = common.fee_for(common.vsize_with_witness(
            tx, [[s, *leaf_sizes(u)] for s, u in zip(sizes, chosen)]), fee_rate)
        if take_all and len(chosen) < len(coins):
            continue
        if sum(u.sats for u in chosen) >= need + fee + common.DUST_LIMIT:
            break
    else:
        total = sum(u.sats for u in coins)
        raise LockError(f"the P2MR wallet holds {total} sats in {len(coins)} coin(s); "
                        f"this payment needs {need} + fees")
    outs, labels = common.build_outputs(sum(u.sats for u in chosen), payments, trailing, change, fee=fee)
    return {"lock": lock, "key_id": key_id, "tx": common.make_tx(chosen, outs, common.SEQUENCE_RBF),
            "coins": chosen, "labels": labels, "counters": counters, "fee": fee}


def sign_plan(ctx, plan, *, title, extra=None, warnings=(), strict=True):
    """Sign every input of a plan_pay() transaction, check it with the node and broadcast it.

    strict: refuse (CounterMoved) if another process used the counters the fee was sized for, so the
    caller can re-plan. Not strict: sign with whatever counters come next and keep the transaction as
    planned (needed once its txid is committed elsewhere, e.g. a channel); the fee rate may differ slightly."""
    lock, key_id, tx, chosen = plan["lock"], plan["key_id"], plan["tx"], plan["coins"]
    ks = ctx.keystore
    spent = [u.as_spent_output() for u in chosen]  # every input's sighash commits to all spent outputs
    stacks, sigs = [], []
    for i, u in enumerate(chosen):
        lk = u.lock or lock  # one of the wallet's addresses: same leaf A, its own control block
        sig, ctr = p2mr.sign_leaf(ks, key_id, tx, spent, i, lk.leaf("A"), stateless=ctx.stateless,
                                  note=common.sig_note(lk, "A", u),
                                  expect_counter=plan["counters"][i] if strict else False)
        stacks.append([sig])
        sigs.append(f"input {i}: " + common.describe_sig(key_id, sig, ctr, ks.kind(key_id) == KIND_HYBRID))
    left = counters_left(ks, key_id)
    if left <= ROTATE_WARN_LEFT and lock.path == Lock.path_for(ctx.cfg, ctx.cfg.p2mr_wallet):
        warnings = list(warnings) + [rotate_hint(left)]
    return common.finish_multi(ctx, lock, tx, chosen, "A", stacks, title=title, signatures=sigs,
                               labels=plan["labels"], extra=extra, warnings=warnings,
                               input_locks=[u.lock or lock for u in chosen])


def pay(ctx, payments, *, trailing=(), fee_rate=1.0, title="P2MR wallet payment", extra=None, warnings=(),
        lock=None, coins=None, change=None):
    """Plan and sign a payment from the P2MR wallet; change returns to the wallet's own P2MR address."""
    for attempt in range(3):
        plan = plan_pay(ctx, payments, trailing=trailing, fee_rate=fee_rate, lock=lock, coins=coins, change=change)
        try:
            return sign_plan(ctx, plan, title=title, extra=extra, warnings=warnings)
        except CounterMoved:
            if attempt == 2:
                raise
            # another process signed with this key; re-plan the fee for the new counters


def fund(ctx, target, sats, fee_rate=1.0):
    """Pay `sats` from the P2MR wallet to a lock's address; the change stays in the P2MR wallet."""
    res = pay(ctx, [Payment(target.spk, sats, f"{target.address} ({target.name})")], fee_rate=fee_rate,
              title=f"funded {target.name} from the P2MR wallet")
    if not ctx.dry_run:
        target.record_funding(res["txid"], 0, sats, "p2mr wallet")  # payments come first: output #0
    res["funding"] = f"{res['txid']}:0 ({sats} sats)"
    return res


def sweep_node_wallet(ctx, fee_rate=1.0):
    """Move every coin in bitcoind's (classical) wallet into the P2MR wallet with `sendall`: no change output."""
    lock = common.wallet_lock(ctx)
    bal = ctx.node.wallet_call("getbalances")["mine"]
    trusted, pending = bal["trusted"], bal["untrusted_pending"]
    if trusted <= 0:
        return {"title": "nothing to sweep", "node_wallet": ctx.cfg.wallet, "trusted": f"{trusted:.8f}",
                "untrusted_pending": f"{pending:.8f}",
                "next": ["unconfirmed coins can be swept once they confirm"] if pending > 0 else []}
    if ctx.dry_run:
        return {"title": "would sweep (dry run)", "amount": f"{trusted:.8f}", "to": lock.address}
    res = ctx.node.call("sendall", f'recipients=["{lock.address}"]', f"fee_rate={fee_rate}",
                        wallet=ctx.cfg.wallet, named=True)
    txid = res["txid"] if isinstance(res, dict) else res
    found = record_incoming(ctx, txid, f"swept from bitcoind wallet {ctx.cfg.wallet}", lock)
    return {
        "title": "swept bitcoind wallet into the P2MR wallet",
        "from": f"{ctx.cfg.wallet} (classical outputs)",
        "to": f"{lock.address} (P2MR)",
        "amount": f"{sum(v for _, v in found)} sats" if found else f"{trusted:.8f} BTC minus fee",
        "txid": txid,
        "links": {"tx": ctx.cfg.tx_url(txid), "p2mr_wallet": ctx.cfg.address_url(lock.address)},
    }


def balance(ctx):
    lock = common.wallet_lock(ctx)
    coins = utxos(ctx, lock)
    res = {
        "title": f"P2MR wallet {lock.name}",
        "address": lock.address,
        "balance": f"{sum(u.sats for u in coins)} sats in {len(coins)} coin(s)",
        "coins": [f"{u.outpoint} {u.sats} sats ({u.confirmations} conf)"
                  + (f" at {u.lock.name}" if u.lock is not None and u.lock is not lock else "") for u in coins],
        "addresses": len(addresses(ctx, lock)),
        "next_counter": ctx.keystore.next_counter(lock.key_id("main")),
        "links": {"address": ctx.cfg.address_url(lock.address)},
        "warnings": [],
    }
    try:
        if getattr(ctx.cfg, "app", False):
            raise NodeError("the app has no bitcoind wallet")
        b = ctx.node.wallet_call("getbalances")["mine"]
        classical = b["trusted"] + b["untrusted_pending"]
        res["bitcoind_wallet"] = f"{ctx.cfg.wallet}: {classical:.8f} BTC (classical outputs)"
        if classical > 0:
            res["warnings"].append("bitcoind's wallet holds coins in classical outputs: stx wallet sweep")
    except (NodeError, KeyError, TypeError):
        pass
    left = counters_left(ctx.keystore, lock.key_id("main"))
    res["stateful_signatures_left"] = left
    res["generation"] = lock.data["params"].get("generation", 1)
    if left <= ROTATE_WARN_LEFT:
        res["warnings"].append(rotate_hint(left))
    for old in retired(ctx):
        held = sum(u.sats for u in utxos(ctx, old))
        if held:
            res["warnings"].append(f"retired wallet {old.name} ({old.address}) holds {held} sats: "
                                   "stx wallet sweep-retired")
    return res


def send(ctx, to_args, op_return_text=None, fee_rate=1.0):
    payments = common.parse_to(ctx, to_args)
    if not payments:
        raise LockError("--to ADDR:SATS is required")
    trailing = [common.op_return_output(op_return_text.encode())] if op_return_text else []
    return pay(ctx, payments, trailing=trailing, fee_rate=fee_rate, title="payment from the P2MR wallet")


def recover(ctx, to_args, fee_rate=1.0, outpoint=None):
    """Leaf B: the backup key moves a matured coin to a new P2MR address (e.g. a fresh wallet)."""
    lock = common.wallet_lock(ctx)
    payments = common.parse_to(ctx, to_args)
    if not payments:
        raise LockError("--to is required: recovery moves the coin to another (P2MR) wallet")
    for p in payments:
        common.require_p2mr(p.spk, f"recovery destination {p.label}")
    utxo = common.find_utxo(ctx, lock, outpoint, min_confirmations=lock.data["recovery_blocks"])
    common.recovery_check(lock, utxo)
    return common.spend_single(ctx, lock, leaf_name="B", signer_key_id=lock.key_id("backup"), payments=payments,
                               sequence=lock.data["recovery_blocks"], fee_rate=fee_rate, utxo=utxo,
                               title=f"P2MR wallet recovery with the backup key")


# ---------------------------------------------------------------------------
# Rotation: a fresh wallet key before the stateful counters run out
# ---------------------------------------------------------------------------
def retired(ctx):
    """Retired wallet generations (locks/<wallet>.genN.json), oldest first."""
    prefix = f"{ctx.cfg.p2mr_wallet}.gen"
    return sorted((lk for lk in common.all_locks(ctx.cfg) if lk.type == LOCK_TYPE and lk.name.startswith(prefix)),
                  key=lambda lk: lk.data["params"].get("generation", 1))


def _move_all(ctx, src, dest, fee_rate, title):
    """Spend every coin of wallet-type lock `src` to `dest` (one output, no change), SWEEP_BATCH coins per tx."""
    coins = utxos(ctx, src)
    out = []
    for i in range(0, len(coins), SWEEP_BATCH):
        batch = coins[i:i + SWEEP_BATCH]
        res = pay(ctx, [], lock=src, coins=batch, fee_rate=fee_rate, title=title,
                  change=Payment(dest.spk, None, f"{dest.address} ({dest.name})"))
        sats = tx_from_hex(res["tx_hex"]).vout[0].nValue
        if not ctx.dry_run:
            dest.record_funding(res["txid"], 0, sats, f"moved from {src.name}")
        out.append((res, len(batch), sats))
    return coins, out


def _retire(ctx, old, new, final_name):
    """Archive `old` as <wallet>.genN and install `new` as the wallet. Each step is an atomic file write and
    a rerun finishes an interrupted switch: the archive is written first, then the wallet file is replaced."""
    gen = old.data["params"].get("generation", 1)
    archive_name = f"{final_name}.gen{gen}"
    old.data["name"] = archive_name
    old.data["params"].update({"retired": common.now(), "successor": new.address})
    old.path = Lock.path_for(ctx.cfg, archive_name)
    old.save()
    next_path = new.path
    new.data["name"] = final_name
    new.path = Lock.path_for(ctx.cfg, final_name)
    new.save()  # replaces the old wallet file in one rename
    os.remove(next_path)
    return old


def rotate(ctx, *, hybrid=None, new_backup=False, recovery_blocks=None, fee_rate=1.0):
    """Make a wallet with a fresh main key, move every coin to it, and retire the old wallet.

    The new wallet is prepared as <wallet>.next.json, so an interrupted or --dry-run rotation resumes
    with the same keys and address instead of making another set."""
    name = ctx.cfg.p2mr_wallet
    old = common.wallet_lock(ctx)
    ks = ctx.keystore
    gen = old.data["params"].get("generation", 1)
    # After a restore, skip generations the wallet's earlier life may have used (see restore.py).
    new_gen = max(gen + 1, old.data["params"].get("next_generation", 0))
    next_name = f"{name}.next"

    if Lock.exists(ctx.cfg, next_name):
        new = Lock.load(ctx.cfg, next_name)
        new_gen = new.data["params"].get("generation", new_gen)
        if new.address == old.address:  # crashed after the switch, before removing the .next file
            os.remove(new.path)
            return {"title": "rotation already complete", "wallet": old.address,
                    "generation": gen, "links": {"address": ctx.cfg.address_url(old.address)}}
        resumed = True
    else:
        old_main = old.key_id("main")
        kind = (KIND_HYBRID if hybrid else "shrincs") if hybrid is not None else ks.kind(old_main)
        backup_id = f"{name}-backup-g{new_gen}" if new_backup else old.key_id("backup")
        new = _create(ctx, next_name, f"{name}-main-g{new_gen}", backup_id, kind,
                      recovery_blocks or old.data["recovery_blocks"], generation=new_gen)
        resumed = False

    left = counters_left(ks, old.key_id("main"))
    coins, moves = _move_all(ctx, old, new, fee_rate, f"wallet rotation: generation {gen} -> {new_gen}")
    res = {
        "title": f"{'checked (dry run)' if ctx.dry_run else 'rotated'} the P2MR wallet: generation {gen} -> {new_gen}",
        "old_wallet": f"{old.address} (key {old.key_id('main')}, {left} stateful signature(s) left before moving)",
        "new_wallet": new.address,
        "new_keys": {"main": f"{new.key_id('main')} ({common.describe_key(ks.pubkey(new.key_id('main')))}), "
                             f"{counters_left(ks, new.key_id('main'))} stateful signatures",
                     "backup": f"{new.key_id('backup')}"
                               f"{' (new)' if new.key_id('backup') != old.key_id('backup') else ' (kept)'}"},
        "moved": f"{sum(u.sats for u in coins)} sats in {len(coins)} coin(s), "
                 f"{sum(s for _, _, s in moves)} after fees",
        "transactions": [f"{r['txid']} ({n} coin(s), fee {r['fee']})" for r, n, _ in moves] or "none (no coins)",
        "links": {"new_wallet": ctx.cfg.address_url(new.address),
                  **{f"tx{i + 1}": ctx.cfg.tx_url(r["txid"]) for i, (r, _, _) in enumerate(moves)}},
        "warnings": [w for r, _, _ in moves for w in r.get("warnings", []) if "rotate" not in w],
    }
    if resumed:
        res["resumed"] = f"used the wallet prepared earlier in {new.path}"
    if ctx.dry_run:
        res["next"] = [f"nothing switched; the new wallet waits in {new.path}: rerun without --dry-run"]
        return res
    archive = _retire(ctx, old, new, name)
    res["old_wallet_file"] = f"{archive.path} (leaf B recovery still works there)"
    res["next"] = [report.confirmation_hint(),
                   "publish the new address wherever you gave out the old one",
                   "coins that still reach the old address: stx wallet sweep-retired"]
    return res


def sweep_retired(ctx, fee_rate=1.0):
    """Move coins that reached a retired wallet's address into the current wallet."""
    w = common.wallet_lock(ctx)
    moved, txs = [], []
    for old in retired(ctx):
        coins, moves = _move_all(ctx, old, w, fee_rate, f"sweep of retired wallet {old.name}")
        if coins:
            moved.append(f"{old.name}: {sum(u.sats for u in coins)} sats in {len(coins)} coin(s)")
            txs += [r["txid"] for r, _, _ in moves]
    if not moved:
        return {"title": "no coins in retired wallets", "retired": [lk.name for lk in retired(ctx)] or "none"}
    return {"title": f"swept retired wallets into {w.name}", "moved": moved, "to": w.address,
            "transactions": txs, "links": {f"tx{i + 1}": ctx.cfg.tx_url(t) for i, t in enumerate(txs)}}
