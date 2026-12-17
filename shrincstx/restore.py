"""Restore the default P2MR wallet from its recovery phrase.

The wallet's keys derive from the phrase by generation (seed.wallet_path): generation g has a main key
and a backup key, and its addresses are the two leaves

    A  <main g> OP_CHECKSIG          B  <N> CSV DROP <backup b> OP_CHECKSIG      (b <= g: rotation may keep a backup)

plus, for address #i, a leaf C nonce derived from the main key's seed. The address also depends on the
key kind (SHRINCS or hybrid) and on N, which are not in the phrase: a restore tries the kinds and the
recovery delays it is given.

Coins are found with the node's scantxoutset (a pruned node has it; no explorer needed). Spent history
is visible only through the explorer, and only if allowed (cfg.use_explorer or explorer=True).

Every generation found comes back as a *retired* wallet (<wallet>.genN) whose keys sign statelessly:
its earlier life may have used any of its one-time counters, and nothing on this machine knows which.
The wallet itself becomes a fresh generation SKIP past the highest one seen, so its counters are
certainly unused, even if a used generation without coins or visible history was missed. Then
`wallet sweep-retired` moves the coins into it (stateless signatures, 5.8 kB each).
"""
from test_framework.script import CScript

from . import p2mr, pqwallet, seed
from .esplora import EsploraError
from .keystore import KIND_HYBRID, KIND_SHRINCS
from .locks import common
from .locks.common import Lock, LockError
from .node import NodeError

SKIP = 3            # fresh generation = highest seen + 1 + SKIP
GAP = SKIP + 3      # stop after this many generations in a row with nothing found
ADDRESS_GAP = 20    # extra receive addresses #1..#ADDRESS_GAP are checked for every generation
SCAN_BATCH = 400


def _ids(name, gen):
    return (f"{name}-main" if gen == 1 else f"{name}-main-g{gen}",
            f"{name}-backup" if gen == 1 else f"{name}-backup-g{gen}")


def candidates(ks, gen, kinds, recovery_blocks_list):
    """Every (kind, recovery blocks, backup generation, address index, spk) generation `gen` may have used."""
    out = []
    for kind in kinds:
        main_path = seed.wallet_path(gen, "main")
        main_pk = ks.derived_pubkey(main_path, kind)
        main_seed = ks.derived_seed(main_path)
        for b in range(gen, 0, -1):
            backup_pk = ks.derived_pubkey(seed.wallet_path(b, "backup"), kind)
            for rb in recovery_blocks_list:
                leaves = [(n, s) for n, s, _ in pqwallet.wallet_leaves(main_pk, backup_pk, rb)]
                out.append((kind, rb, b, 0, bytes(p2mr.build_tree(leaves).scriptPubKey)))
                for i in range(1, ADDRESS_GAP + 1):
                    c = pqwallet.address_leaf(pqwallet.address_nonce_from_seed(main_seed, i), i)
                    tree = p2mr.build_tree(leaves + [(c[0], c[1])])
                    out.append((kind, rb, b, i, bytes(tree.scriptPubKey)))
    return out


def scan_coins(ctx, spks):
    """{spk: [(txid, vout, sats, height)]} for the given scriptPubKeys, from the node's UTXO set."""
    found = {}
    spks = list(dict.fromkeys(spks))
    for i in range(0, len(spks), SCAN_BATCH):
        res = ctx.node.call("scantxoutset", "start", [f"raw({s.hex()})" for s in spks[i:i + SCAN_BATCH]])
        if not res or not res.get("success", True):
            raise NodeError("scantxoutset did not finish")
        for u in res.get("unspents", []):
            found.setdefault(bytes.fromhex(u["scriptPubKey"]), []).append(
                (u["txid"], u["vout"], common._sats(u["amount"]), u.get("height", 0)))
    return found


def has_history(ctx, spk):
    """True/False from the explorer, None if it cannot tell."""
    try:
        a = ctx.esplora.get_json(f"/address/{p2mr.address_of_spk(spk)}")
    except (EsploraError, OSError, ValueError, AttributeError):
        return None
    return (a.get("chain_stats", {}).get("tx_count", 0) + a.get("mempool_stats", {}).get("tx_count", 0)) > 0


def restore(ctx, *, kinds=(KIND_SHRINCS, KIND_HYBRID), recovery_blocks=(common.DEFAULT_RECOVERY_BLOCKS,),
            new_kind=KIND_SHRINCS, new_recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS, explorer=None,
            progress=lambda text: None):
    """Find the phrase's wallet generations and their coins; set them up as retired wallets with stateless
    keys and make a fresh current wallet. Returns a report."""
    ks, cfg, name = ctx.keystore, ctx.cfg, ctx.cfg.p2mr_wallet
    if not ks.has_master():
        raise LockError("the keystore has no recovery phrase")
    if Lock.exists(cfg, name):
        raise LockError(f"a wallet {name!r} exists already ({Lock.path_for(cfg, name)}); restore into a new app home")
    explorer = cfg.use_explorer if explorer is None else explorer
    recovery_blocks = list(dict.fromkeys(int(r) for r in recovery_blocks))

    found = {}   # gen -> {"kind", "rb", "backup", "coins": {index: [...]}, "history": bool}
    gen, empty = 0, 0
    while empty < GAP:
        gen += 1
        progress(f"generation {gen}: deriving keys and addresses")
        cands = candidates(ks, gen, kinds, recovery_blocks)
        coins = scan_coins(ctx, [c[4] for c in cands])
        hit = None
        for kind, rb, b, i, spk in cands:
            if coins.get(spk):
                hit = hit or {"kind": kind, "rb": rb, "backup": b, "coins": {}, "history": True}
                if (kind, rb, b) == (hit["kind"], hit["rb"], hit["backup"]):
                    hit["coins"][i] = [(t, v, s, h, spk) for t, v, s, h in coins[spk]]
        if hit is None and explorer:
            progress(f"generation {gen}: no coins; asking the explorer for spent history")
            for kind, rb, b, i, spk in cands:
                if i == 0 and has_history(ctx, spk):
                    hit = {"kind": kind, "rb": rb, "backup": b, "coins": {}, "history": True}
                    break
        if hit:
            found[gen] = hit
            empty = 0
        else:
            empty += 1

    top = max(found, default=0)
    retired = []
    for g, f in sorted(found.items()):
        main_id, _ = _ids(name, g)
        _, backup_id = _ids(name, f["backup"])
        main_pk = _restored_key(ks, main_id, seed.wallet_path(g, "main"), f["kind"])
        backup_pk = _restored_key(ks, backup_id, seed.wallet_path(f["backup"], "backup"), f["kind"])
        lock = Lock.create(cfg, f"{name}.gen{g}", pqwallet.LOCK_TYPE,
                           pqwallet.wallet_leaves(main_pk, backup_pk, f["rb"]),
                           keys={"main": common.key_record(ks, main_id), "backup": common.key_record(ks, backup_id)},
                           params={"generation": g, "retired": common.now(), "restored": True},
                           recovery_blocks=f["rb"])
        main_seed = ks.derived_seed(seed.wallet_path(g, "main"))
        sats = 0
        for i, utxos in sorted(f["coins"].items()):
            target = lock
            if i:
                leaves = [(n, bytes.fromhex(lock.data["leaves"][n]["script"]), lock.data["leaves"][n]["role"])
                          for n in ("A", "B")]
                leaves.append(pqwallet.address_leaf(pqwallet.address_nonce_from_seed(main_seed, i), i))
                target = Lock.create(cfg, f"{lock.name}.addr{i}", pqwallet.ADDR_TYPE, leaves,
                                     keys=dict(lock.data["keys"]), recovery_blocks=f["rb"],
                                     params={"wallet": lock.name, "index": i, "label": "restored",
                                             "generation": g})
            for t, v, s, _, _ in utxos:
                target.record_funding(t, v, s, "found by restore")
                sats += s
        retired.append((lock, sats, sum(len(u) for u in f["coins"].values())))

    new_gen = top + 1 + SKIP
    main_id, backup_id = _ids(name, new_gen)
    main_pk = common.ensure_key(ks, main_id, new_kind, path=seed.wallet_path(new_gen, "main"))
    backup_pk = common.ensure_key(ks, backup_id, new_kind, path=seed.wallet_path(new_gen, "backup"))
    wallet = Lock.create(cfg, name, pqwallet.LOCK_TYPE, pqwallet.wallet_leaves(main_pk, backup_pk, new_recovery_blocks),
                         keys={"main": common.key_record(ks, main_id), "backup": common.key_record(ks, backup_id)},
                         params={"generation": new_gen}, recovery_blocks=new_recovery_blocks)
    total = sum(s for _, s, _ in retired)
    res = {
        "title": "wallet restored from the recovery phrase",
        "scanned": f"generations 1..{gen} ({', '.join(kinds)}; recovery delay {', '.join(map(str, recovery_blocks))} "
                   f"blocks; addresses #0..#{ADDRESS_GAP}){'; spent history from the explorer' if explorer else ''}",
        "found": [f"generation {lk.data['params']['generation']}: {s} sats in {n} coin(s) "
                  f"({lk.address}; keys sign statelessly)" for lk, s, n in retired] or "nothing",
        "wallet": f"{wallet.address} (fresh generation {new_gen}: stateful signatures available)",
        "links": {"wallet": cfg.address_url(wallet.address)},
    }
    if total:
        res["next"] = [f"move the {total} sats found into the wallet: wallet sweep-retired "
                       "(Wallets view: Sweep retired)"]
    else:
        res["next"] = ["no coins found: if you expected some, check the key kind and recovery delay, "
                       "and that the node is fully synced"]
    return res


def _restored_key(ks, key_id, path, kind):
    if not ks.has(key_id):
        ks.new_key(key_id, kind=kind, path=path, restored=True)
    return ks.pubkey(key_id)
