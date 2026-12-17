"""Where coins are found: the explorer (a repository checkout's default) or the local node alone (the app).

The node alone: scantxoutset over the scriptPubKeys of every lock file at once, cached until the next
block, so a dashboard refresh costs one scan per block rather than one per address. It sees confirmed
coins only; unconfirmed ones are found through the fundings each lock file records (checked with
gettxout, which includes the mempool). Either way, every candidate is checked with the node."""
import threading

from .esplora import EsploraError

_LOCK = threading.Lock()
_CACHE = {}  # node datadir/conf -> {"tip": block hash, "spks": set, "found": {spk: [(txid, vout)]}}


def _key(cfg):
    return (cfg.datadir, cfg.conf, cfg.locks_dir)


def _known_spks(ctx):
    from .locks import common
    return {lk.spk for lk in common.all_locks(ctx.cfg)}


def scan(ctx, spks):
    """{spk: [(txid, vout)]} of confirmed coins, from the node's UTXO set (one scan per block)."""
    spks = {bytes(s) for s in spks}
    tip = ctx.node.call("getbestblockhash")
    with _LOCK:
        c = _CACHE.get(_key(ctx.cfg))
        if c and c["tip"] == tip and spks <= c["spks"]:
            return c["found"]
        want = spks | _known_spks(ctx) | (c["spks"] if c else set())
        found = {}
        res = ctx.node.call("scantxoutset", "start", [f"raw({s.hex()})" for s in sorted(want)])
        for u in (res or {}).get("unspents", []):
            found.setdefault(bytes.fromhex(u["scriptPubKey"]), []).append((u["txid"], u["vout"]))
        _CACHE[_key(ctx.cfg)] = {"tip": tip, "spks": want, "found": found}
        return found


def forget():
    with _LOCK:
        _CACHE.clear()


def outpoints(ctx, address, spk):
    """Candidate (txid, vout) coins at an address: the explorer's view, or the node's UTXO set."""
    if getattr(ctx.cfg, "use_explorer", True):
        try:
            return [(u["txid"], u["vout"]) for u in ctx.esplora.utxos(address)]
        except EsploraError:
            return []
    return list(scan(ctx, [spk]).get(bytes(spk), []))
