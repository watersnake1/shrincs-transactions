"""Terminal dashboard (curses): the P2MR wallet, every P2MR output this repo holds, classical outputs in
bitcoind's bridge wallet, balances, addresses, and the pqln Lightning nodes and channels.

  ./stx dash                 interactive: 1-5 or Tab switch view, Up/Down select, r refresh, q quit
  ./stx dash --once          print one snapshot as text and exit
  ./stx --json dash --once   the snapshot as JSON

Everything comes from the local node: one scantxoutset over every P2MR address we own (confirmed coins),
gettxout for recorded but unconfirmed ones, listunspent for bitcoind's classical wallet, and the pqln
nodes' control ports (falling back to their channel files when a node is stopped).
"""
import curses
import datetime
import glob
import json
import os
import threading
import time
from decimal import Decimal

from . import pqln as pqln_mod
from .keystore import KeystoreError
from .locks import common
from .locks.common import LockError
from .node import NodeError

VIEWS = ["Overview", "P2MR outputs", "Classical outputs", "Lightning", "Addresses"]
LN_LIVE_STATES = ("OPENING", "AWAITING_FUNDING", "NORMAL", "SPLICING", "SHUTDOWN", "CLOSING")


def _sats(btc_amount):
    return int(Decimal(str(btc_amount)) * 100_000_000)


def _fmt(sats):
    return f"{sats:,}" if isinstance(sats, int) else str(sats)


def addr_kind(address):
    """(kind, quantum_safe) from a signet address's prefix."""
    a = address or ""
    if a.startswith("tb1z"):
        return "P2MR", True
    if a.startswith("tb1p"):
        return "P2TR", False
    if a.startswith("tb1q"):
        return ("P2WSH" if len(a) > 50 else "P2WPKH"), False
    if a[:1] in ("m", "n"):
        return "P2PKH", False
    if a[:1] == "2":
        return "P2SH", False
    return "?", False


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------
class Collector:
    """Builds snapshots; remembers pqln wallet addresses so `pqaddress` (slow: it scans) runs once per node."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.pqln_addr = {}

    def _try(self, errors, what, f, default=None):
        try:
            return f()
        except (NodeError, LockError, KeystoreError, OSError, RuntimeError, ValueError, KeyError) as e:
            errors.append(f"{what}: {e}")
            return default

    def collect(self):
        ctx, node, cfg = self.ctx, self.ctx.node, self.ctx.cfg
        errors, warnings = [], []
        snap = {"taken": datetime.datetime.now().strftime("%H:%M:%S"), "errors": errors, "warnings": warnings}

        chain = self._try(errors, "node", lambda: node.call("getblockchaininfo"), {}) or {}
        net = self._try(errors, "node", lambda: node.call("getnetworkinfo"), {}) or {}
        mempool = self._try(errors, "node", lambda: node.call("getmempoolinfo"), {}) or {}
        height = int(chain.get("blocks", 0))
        snap["chain"] = {"height": height, "headers": int(chain.get("headers", 0)), "peers": net.get("connections"),
                         "version": net.get("subversion"), "mempool_txs": mempool.get("size"),
                         "syncing": bool(chain.get("initialblockdownload"))}

        locks = self._try(errors, "locks", lambda: common.all_locks(cfg), []) or []
        wallet = next((lk for lk in locks if lk.name == cfg.p2mr_wallet), None)
        snap["wallet"] = self._wallet_info(wallet, errors)
        lightning = self._lightning(errors)
        snap["lightning"] = lightning

        # P2MR addresses we own -> owner description.
        owners = {}
        for lk in locks:
            owners[lk.address] = self._lock_owner(lk, wallet)
        for n in lightning["nodes"]:
            if n.get("pq_address"):
                owners[n["pq_address"]] = {"name": n["name"], "kind": "pqln wallet", "group": "lightning",
                                           "details": [f"pqln node {n['name']}'s own P2MR wallet "
                                                       f"(proposal {n.get('proposal', '?')})"]}
        coins = self._scan(owners, locks, height, errors)
        coins += self._channel_outputs(lightning, coins, height, errors)
        snap["p2mr"] = sorted(coins, key=lambda c: (c["group"] != "wallet", c["name"], -c["sats"]))

        snap["classical"] = self._classical(errors)
        snap["addresses"] = self._addresses(locks, wallet, lightning, coins, errors)
        snap["balances"] = self._balances(snap)

        if snap["classical"]:
            warnings.append(f"{len(snap['classical'])} classical (non-quantum-safe) output(s) in bitcoind's wallet: "
                            "stx wallet sweep moves them into P2MR")
        w = snap["wallet"]
        if w and w.get("counters_left") is not None and w["counters_left"] <= 10:
            warnings.append(f"the wallet key has {w['counters_left']} stateful signature(s) left: stx wallet rotate")
        for c in snap["p2mr"]:
            if c["group"] == "retired":
                warnings.append(f"retired wallet {c['name']} holds {c['sats']:,} sats: stx wallet sweep-retired")
        if snap["chain"]["syncing"]:
            warnings.append("the node is still syncing; balances may be incomplete")
        return snap

    def _wallet_info(self, wallet, errors):
        if wallet is None:
            errors.append("no P2MR wallet: run stx wallet init")
            return None
        ks = self.ctx.keystore
        from .pqwallet import counters_left
        main, backup = wallet.key_id("main"), wallet.key_id("backup")
        return {
            "name": wallet.name, "address": wallet.address,
            "generation": wallet.data["params"].get("generation", 1),
            "main_key": main, "kind": self._try(errors, "keystore", lambda: ks.kind(main), "?"),
            "counters_left": self._try(errors, "keystore", lambda: counters_left(ks, main)),
            "backup_key": backup, "recovery_blocks": wallet.data["recovery_blocks"],
        }

    def _lock_owner(self, lk, wallet):
        ks = self.ctx.keystore
        name, wname = lk.name, self.ctx.cfg.p2mr_wallet
        if lk.type == "p2mr-wallet":
            if name == wname:
                kind, group = "P2MR wallet", "wallet"
            elif name == f"{wname}.next":
                kind, group = "prepared rotation", "retired"
            else:
                kind, group = "retired wallet", "retired"
        else:
            kind, group = lk.type, "lock"
        details = [f"{n}: {v['role']}  [{v['asm']}]" for n, v in lk.data["leaves"].items()]
        for role, rec in lk.data.get("keys", {}).items():
            key_id = rec.get("id") if isinstance(rec, dict) else rec
            if not key_id:
                continue
            try:
                nc = ks.next_counter(key_id)
                details.append(f"key {role}: {key_id}, next counter {nc if nc is not None else 'stateless only'}")
            except (KeystoreError, KeyError):
                details.append(f"key {role}: {key_id} (not in this keystore)")
        return {"name": name, "kind": kind, "group": group, "recovery_blocks": lk.data.get("recovery_blocks"),
                "lock_file": lk.path, "details": details,
                "fundings": [(f["txid"], f["vout"]) for f in lk.data.get("fundings", []) if f.get("vout") is not None]}

    def _scan(self, owners, locks, height, errors):
        """Confirmed coins at our P2MR addresses (one scantxoutset), plus recorded unconfirmed ones (gettxout)."""
        node = self.ctx.node
        by_spk, found = {}, {}
        for addr, own in owners.items():
            try:
                by_spk[node.address_spk(addr).hex()] = (addr, own)
            except NodeError as e:
                errors.append(f"{addr}: {e}")
        res = None
        for _ in range(10):  # pqln nodes scan too; only one scan runs at a time
            try:
                res = node.call("scantxoutset", "start", [f"addr({a})" for a in owners])
                break
            except NodeError as e:
                if "in progress" not in str(e):
                    errors.append(f"scantxoutset: {e}")
                    break
                time.sleep(1)
        for u in (res or {}).get("unspents", []):
            hit = by_spk.get(u["scriptPubKey"])
            if hit:
                conf = height - int(u["height"]) + 1 if u.get("height") else 0
                found[(u["txid"], u["vout"])] = self._coin(hit, u["txid"], u["vout"], _sats(u["amount"]), conf)
        for addr, own in owners.items():  # change/fundings we recorded that are still in the mempool
            for txid, vout in own.get("fundings", []):
                if (txid, vout) in found:
                    continue
                out = self._try(errors, "gettxout", lambda: node.gettxout(txid, vout))
                if out and out["scriptPubKey"]["hex"] in by_spk and int(out.get("confirmations", 0)) == 0:
                    found[(txid, vout)] = self._coin(by_spk[out["scriptPubKey"]["hex"]], txid, vout,
                                                     _sats(out["value"]), 0)
        return list(found.values())

    @staticmethod
    def _coin(hit, txid, vout, sats, conf):
        addr, own = hit
        rb = own.get("recovery_blocks")
        if conf == 0:
            status = "unconfirmed"
        elif rb and conf >= rb:
            status = "spendable (A); recovery open (B)"
        else:
            status = "spendable (A)" if own["group"] != "lightning" else "spendable"
        return {"name": own["name"], "kind": own["kind"], "group": own["group"], "address": addr,
                "outpoint": f"{txid}:{vout}", "sats": sats, "conf": conf, "status": status,
                "details": own.get("details", []) + ([f"leaf B (recovery) after {rb} confirmations: "
                                                      f"{'open' if conf >= rb else f'{rb - conf} more block(s)'}"]
                                                     if rb else [])}

    def _channel_outputs(self, lightning, coins, height, errors):
        """Unspent channel funding outputs (P2MR 2-of-2), once per channel."""
        out, seen = [], {c["outpoint"] for c in coins}
        for ch in lightning["channels"]:
            op = ch.get("funding")
            if not op or op in seen or op.startswith("None"):
                continue
            seen.add(op)
            txid, vout = op.rsplit(":", 1)
            txo = self._try(errors, "gettxout", lambda: self.ctx.node.gettxout(txid, int(vout)))
            if not txo:
                continue
            conf = int(txo.get("confirmations", 0))
            addr = txo["scriptPubKey"].get("address", "")
            peers = " <-> ".join(sorted({ch["node"], ch["peer"]}))
            out.append({"name": peers, "kind": "LN channel", "group": "lightning", "address": addr,
                        "outpoint": op, "sats": _sats(txo["value"]), "conf": conf,
                        "status": f"channel {ch['state']}",
                        "details": [f"channel {ch['channel_id']}", f"2-of-2 P2MR funding output, proposal {ch['proposal']}",
                                    f"funded by {ch['funding_source'] or '?'}; closes pay {ch['close_to']}"]})
        return out

    def _classical(self, errors):
        rows = self._try(errors, "bitcoind wallet", lambda: self.ctx.node.wallet_call("listunspent", 0), []) or []
        out = []
        for u in rows:
            kind, _ = addr_kind(u.get("address"))
            out.append({"address": u.get("address", "?"), "type": kind, "outpoint": f"{u['txid']}:{u['vout']}",
                        "sats": _sats(u["amount"]), "conf": int(u.get("confirmations", 0)),
                        "label": u.get("label", ""), "desc": u.get("desc", ""),
                        "wallet": self.ctx.cfg.wallet})
        return sorted(out, key=lambda r: -r["sats"])

    def _lightning(self, errors):
        nodes, channels = [], []
        ln_dir = pqln_mod.LN_DIR
        names = sorted(n for n in os.listdir(ln_dir) if os.path.exists(os.path.join(ln_dir, n, "pqln-ports.json"))) \
            if os.path.isdir(ln_dir) else []
        ids = {}
        for name in names:
            n = {"name": name, "running": bool(pqln_mod._pid(name))}
            try:
                with open(os.path.join(ln_dir, name, "pqln-options.json")) as f:
                    opts = json.load(f)
                n["proposal"] = opts[opts.index("--proposal") + 1] if "--proposal" in opts else "dual-leaf"
            except (OSError, ValueError, IndexError):
                n["proposal"] = "?"
            chans = []
            if n["running"]:
                try:
                    info = pqln_mod._call(name, "getinfo", timeout=10)
                    n.update(node_id=info["node_id"], peers=len(info["peers"]), peer_port=info["peer_port"],
                             proposal=info["proposal"])
                    if name not in self.pqln_addr:
                        self.pqln_addr[name] = pqln_mod._call(name, "pqaddress", timeout=120)
                    pq = self.pqln_addr[name]
                    n.update(pq_address=pq["address"], shrincs_counter=pq.get("shrincs_counter"))
                    chans = pqln_mod._call(name, "listchannels", timeout=20)
                except (OSError, RuntimeError, KeyError) as e:
                    errors.append(f"pqln {name}: {e}")
            if not chans:  # stopped (or not answering): read the channel files
                for fn in glob.glob(os.path.join(ln_dir, name, "channels", "*.json")):
                    try:
                        with open(fn) as f:
                            d = json.load(f)
                    except (OSError, ValueError):
                        continue
                    me = "opener" if d.get("is_opener") else "accepter"
                    bal = d.get("snap", {}).get("bal", {})
                    chans.append({"channel_id": d["channel_id"], "peer_id": d.get("peer_id"), "state": d.get("state"),
                                  "proposal": d.get("proposal"), "capacity_sat": d.get("funding_sat"),
                                  "local_msat": bal.get(me, 0), "remote_msat": bal.get("accepter" if me == "opener" else "opener", 0),
                                  "htlcs": d.get("snap", {}).get("htlcs", []),
                                  "funding": f"{d.get('funding_txid')}:{d.get('funding_vout')}",
                                  "funding_source": d.get("funding_source"), "is_opener": d.get("is_opener")})
            if n.get("node_id"):
                ids[n["node_id"]] = name
            for c in chans:
                c["_node"] = name
            channels += chans
            nodes.append(n)
        wallet_spk = None
        try:
            wallet_spk = common.wallet_lock(self.ctx).spk.hex()
        except LockError:
            pass
        out = []
        for c in channels:
            close_to = self._close_to(c["_node"], c["channel_id"])
            out.append({
                "node": c["_node"], "peer": ids.get(c.get("peer_id"), (c.get("peer_id") or "?")[:12] + "…"),
                "channel_id": c["channel_id"], "state": c.get("state"), "proposal": c.get("proposal"),
                "capacity": c.get("capacity_sat") or 0, "local": (c.get("local_msat") or 0) // 1000,
                "remote": (c.get("remote_msat") or 0) // 1000, "htlcs": len(c.get("htlcs") or []),
                "funding": c.get("funding"),
                "funding_source": c.get("funding_source") or ("peer" if c.get("is_opener") is False else "?"),
                "close_to": ("the stx P2MR wallet" if close_to and close_to == wallet_spk
                             else close_to or f"{c['_node']}'s pqln wallet"),
                "closing_txid": c.get("closing_txid"),
            })
        for n in nodes:
            mine = [c for c in out if c["node"] == n["name"]]
            n["channels"] = len(mine)
            n["open_channels"] = sum(1 for c in mine if c["state"] in LN_LIVE_STATES)
        return {"nodes": nodes, "channels": out}

    @staticmethod
    def _close_to(node, cid):
        try:
            with open(os.path.join(pqln_mod.LN_DIR, node, "channels", cid + ".json")) as f:
                return json.load(f).get("close_to")
        except (OSError, ValueError):
            return None

    def _addresses(self, locks, wallet, lightning, coins, errors):
        held = {}
        for c in coins:
            held[c["address"]] = held.get(c["address"], 0) + c["sats"]
        rows = []

        def add(role, address, note=""):
            kind, safe = addr_kind(address)
            rows.append({"role": role, "address": address, "kind": kind, "quantum_safe": safe,
                         "holding": held.get(address, 0), "note": note})

        if wallet:
            add("P2MR wallet (receive here)", wallet.address, "faucet claims and all change land here")
        for lk in locks:
            if lk is wallet:
                continue
            add(f"{self._lock_owner(lk, wallet)['kind']}: {lk.name}", lk.address, lk.path)
        for n in lightning["nodes"]:
            if n.get("pq_address"):
                add(f"pqln wallet: {n['name']}", n["pq_address"], f"node {n['name']} ({n.get('proposal')})")
        for c in coins:
            if c["kind"] == "LN channel":
                add(f"LN channel: {c['name']}", c["address"], c["outpoint"])
        recv = self._try(errors, "bitcoind wallet",
                         lambda: self.ctx.node.wallet_call("listreceivedbyaddress", 0, True), []) or []
        unspent = {}
        for u in self._try(errors, "bitcoind wallet", lambda: self.ctx.node.wallet_call("listunspent", 0), []) or []:
            unspent[u.get("address")] = unspent.get(u.get("address"), 0) + _sats(u["amount"])
        for r in recv:
            kind, safe = addr_kind(r["address"])
            rows.append({"role": f"bitcoind {self.ctx.cfg.wallet}", "address": r["address"], "kind": kind,
                         "quantum_safe": safe, "holding": unspent.get(r["address"], 0),
                         "note": f"received {_sats(r['amount']):,} sats in total" if r.get("amount") else "unused"})
        return rows

    @staticmethod
    def _balances(snap):
        def total(group, conf=None):
            return sum(c["sats"] for c in snap["p2mr"] if c["group"] == group and (conf is None or
                       (c["conf"] > 0) == conf))
        ln_local = sum(c["local"] for c in snap["lightning"]["channels"] if c["state"] in LN_LIVE_STATES)
        b = {
            "p2mr_wallet_confirmed": total("wallet", True),
            "p2mr_wallet_unconfirmed": total("wallet", False),
            "locks": total("lock"),
            "retired_wallets": total("retired"),
            "pqln_wallets": sum(c["sats"] for c in snap["p2mr"] if c["kind"] == "pqln wallet"),
            "lightning_local": ln_local,
            "classical": sum(r["sats"] for r in snap["classical"]),
        }
        b["quantum_safe"] = (b["p2mr_wallet_confirmed"] + b["p2mr_wallet_unconfirmed"] + b["locks"]
                             + b["retired_wallets"] + b["pqln_wallets"] + b["lightning_local"])
        b["total"] = b["quantum_safe"] + b["classical"]
        return b


# ---------------------------------------------------------------------------
# Views: rows for each list view (shared by curses and --once)
# ---------------------------------------------------------------------------
def table(snap, view):
    """(columns, rows, details_fn) for a list view. columns: [(title, width, align)]; rows: list of lists."""
    if view == "P2MR outputs":
        cols = [("Owner", 22, "<"), ("Kind", 17, "<"), ("Sats", 14, ">"), ("Conf", 6, ">"),
                ("Status", 32, "<"), ("Outpoint", 70, "<")]
        items = snap["p2mr"]
        rows = [[c["name"], c["kind"], _fmt(c["sats"]), str(c["conf"]), c["status"], c["outpoint"]] for c in items]

        def det(i):
            c = items[i]
            return [f"{c['kind']} {c['name']}  {c['sats']:,} sats  {c['conf']} confirmation(s)",
                    f"address  {c['address']}", f"outpoint {c['outpoint']}"] + c["details"]
        return cols, rows, det, items
    if view == "Classical outputs":
        cols = [("Address", 46, "<"), ("Type", 7, "<"), ("Sats", 14, ">"), ("Conf", 6, ">"), ("Outpoint", 70, "<")]
        items = snap["classical"]
        rows = [[r["address"], r["type"], _fmt(r["sats"]), str(r["conf"]), r["outpoint"]] for r in items]

        def det(i):
            r = items[i]
            return [f"{r['type']} output in bitcoind wallet {r['wallet']}: NOT quantum-safe",
                    f"address  {r['address']}", f"outpoint {r['outpoint']}", f"descriptor {r['desc']}",
                    "move it into P2MR: ./stx wallet sweep (once confirmed)"]
        return cols, rows, det, items
    if view == "Lightning":
        cols = [("Node", 8, "<"), ("Peer", 14, "<"), ("State", 17, "<"), ("Capacity", 11, ">"),
                ("Local", 11, ">"), ("Remote", 11, ">"), ("HTLCs", 5, ">"), ("Funded by", 9, "<"),
                ("Closes pay", 22, "<"), ("Channel", 18, "<")]
        items = snap["lightning"]["channels"]
        rows = [[c["node"], c["peer"], c["state"] or "?", _fmt(c["capacity"]), _fmt(c["local"]), _fmt(c["remote"]),
                 str(c["htlcs"]), c["funding_source"] or "?", c["close_to"][:22], c["channel_id"][:16] + "…"]
                for c in items]

        def det(i):
            c = items[i]
            return [f"channel {c['channel_id']}  ({c['proposal']})",
                    f"{c['node']} <-> {c['peer']}: {c['state']}, capacity {c['capacity']:,} sats, "
                    f"local {c['local']:,} / remote {c['remote']:,}, {c['htlcs']} pending HTLC(s)",
                    f"funding  {c['funding']} (from {c['funding_source']})", f"closes pay {c['close_to']}",
                    f"close: ./pqln cli {c['node']} close {c['channel_id']} pqc"]
        return cols, rows, det, items
    if view == "Addresses":
        cols = [("Role", 30, "<"), ("Kind", 7, "<"), ("PQ", 3, "<"), ("Holding", 14, ">"), ("Address", 64, "<")]
        items = snap["addresses"]
        rows = [[a["role"], a["kind"], "yes" if a["quantum_safe"] else "NO", _fmt(a["holding"]), a["address"]]
                for a in items]

        def det(i):
            a = items[i]
            return [a["role"], f"address {a['address']}",
                    f"{a['kind']}, {'quantum-safe' if a['quantum_safe'] else 'NOT quantum-safe'}, "
                    f"holding {a['holding']:,} sats", a["note"]]
        return cols, rows, det, items
    raise ValueError(view)


def overview_lines(snap):
    """[(text, style)] for the overview; style is one of None, 'head', 'good', 'warn', 'bad', 'dim'."""
    b, ch, w = snap["balances"], snap["chain"], snap["wallet"]
    L = [("Balances (sats)", "head")]

    def row(label, v, style=None):
        L.append((f"  {label:<38}{v:>16,}", style))
    row("P2MR wallet, confirmed", b["p2mr_wallet_confirmed"], "good")
    row("P2MR wallet, unconfirmed", b["p2mr_wallet_unconfirmed"])
    row("other P2MR locks (pwlock/attest/multisig)", b["locks"])
    row("retired wallets", b["retired_wallets"], "warn" if b["retired_wallets"] else None)
    row("pqln node wallets (P2MR)", b["pqln_wallets"])
    row("Lightning, local side of open channels", b["lightning_local"])
    L.append(("  " + "-" * 54, "dim"))
    row("quantum-safe total", b["quantum_safe"], "good")
    row("classical outputs (bitcoind wallet)", b["classical"], "bad" if b["classical"] else None)
    row("total", b["total"], "head")
    L.append(("", None))
    if w:
        L.append(("Main wallet (stx P2MR wallet)", "head"))
        L.append((f"  address     {w['address']}", None))
        L.append((f"  generation  {w['generation']}, key {w['main_key']} ({w['kind']}), "
                  f"{w['counters_left']} stateful signature(s) left", "warn" if (w['counters_left'] or 0) <= 10 else None))
        L.append((f"  recovery    leaf B: {w['backup_key']} after {w['recovery_blocks']} blocks", None))
        n = sum(1 for c in snap["p2mr"] if c["group"] == "wallet")
        L.append((f"  coins       {n}", None))
        L.append(("", None))
    ln = snap["lightning"]
    L.append(("Lightning (pqln)", "head"))
    if not ln["nodes"]:
        L.append(("  no pqln nodes: ./pqln start alice --proposal hashcover", "dim"))
    for n in ln["nodes"]:
        state = "running" if n["running"] else "stopped"
        L.append((f"  {n['name']:<8} {state:<8} {n.get('proposal', '?'):<12} "
                  f"{n.get('open_channels', 0)} open / {n.get('channels', 0)} channel(s)  "
                  f"{('node ' + n['node_id'][:16] + '…') if n.get('node_id') else ''}",
                  "good" if n["running"] else "dim"))
    L.append(("", None))
    L.append(("Chain", "head"))
    L.append((f"  height {ch['height']}{' (syncing, headers ' + str(ch['headers']) + ')' if ch['syncing'] else ''}, "
              f"{ch['peers']} peer(s), mempool {ch['mempool_txs']} tx, node {ch['version']}", None))
    if snap["warnings"] or snap["errors"]:
        L.append(("", None))
    for x in snap["warnings"]:
        L.append((f"  ! {x}", "warn"))
    for x in snap["errors"]:
        L.append((f"  x {x}", "bad"))
    return L


def render_text(snap):
    out = [f"SHRINCSnet dashboard  (snapshot {snap['taken']})", ""]
    out += [t for t, _ in overview_lines(snap)]
    for view in VIEWS[1:]:
        cols, rows, _, _ = table(snap, view)
        out += ["", f"== {view} ({len(rows)})"]
        out.append("  " + "  ".join(f"{t:{a}{w}}" for t, w, a in cols).rstrip())
        for r in rows:
            out.append("  " + "  ".join(f"{str(v)[:w]:{a}{w}}" for v, (_, w, a) in zip(r, cols)).rstrip())
        if not rows:
            out.append("  (none)")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# curses UI
# ---------------------------------------------------------------------------
class Dashboard:
    def __init__(self, ctx, interval=60):
        self.collector = Collector(ctx)
        self.interval = interval
        self.snap = None
        self.busy = False
        self.error = None
        self.view = 0
        self.sel = {v: 0 for v in VIEWS}
        self.top = {v: 0 for v in VIEWS}
        self._lock = threading.Lock()
        self._wake = threading.Event()

    def _refresher(self):
        while True:
            self.busy = True
            try:
                snap = self.collector.collect()
                with self._lock:
                    self.snap, self.error = snap, None
            except Exception as e:  # noqa: BLE001  (keep the UI alive; show the error)
                self.error = f"{type(e).__name__}: {e}"
            self.busy = False
            self._wake.wait(self.interval)
            self._wake.clear()

    def run(self):
        threading.Thread(target=self._refresher, daemon=True).start()
        curses.wrapper(self._main)

    def _colors(self):
        self.style = {None: curses.A_NORMAL, "dim": curses.A_DIM, "head": curses.A_BOLD}
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            for i, c in enumerate([curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_RED, curses.COLOR_CYAN], 1):
                curses.init_pair(i, c, -1)
            self.style.update(good=curses.color_pair(1), warn=curses.color_pair(2), bad=curses.color_pair(3) | curses.A_BOLD,
                              head=curses.color_pair(4) | curses.A_BOLD)
        else:
            self.style.update(good=curses.A_NORMAL, warn=curses.A_BOLD, bad=curses.A_BOLD)

    @staticmethod
    def _put(win, y, x, text, attr=0):
        h, w = win.getmaxyx()
        if 0 <= y < h and x < w:
            try:
                win.addnstr(y, x, text, max(0, w - x - 1), attr)
            except curses.error:
                pass

    def _main(self, scr):
        curses.curs_set(0)
        self._colors()
        scr.timeout(400)
        while True:
            self._draw(scr)
            k = scr.getch()
            if k in (ord("q"), 27):
                return
            if k in (ord("r"), ord("R")):
                self._wake.set()
            elif k in (9, curses.KEY_RIGHT):
                self.view = (self.view + 1) % len(VIEWS)
            elif k in (curses.KEY_BTAB, curses.KEY_LEFT):
                self.view = (self.view - 1) % len(VIEWS)
            elif ord("1") <= k <= ord(str(len(VIEWS))):
                self.view = k - ord("1")
            elif k in (curses.KEY_DOWN, ord("j")):
                self.sel[VIEWS[self.view]] += 1
            elif k in (curses.KEY_UP, ord("k")):
                self.sel[VIEWS[self.view]] = max(0, self.sel[VIEWS[self.view]] - 1)
            elif k == curses.KEY_NPAGE:
                self.sel[VIEWS[self.view]] += 10
            elif k == curses.KEY_PPAGE:
                self.sel[VIEWS[self.view]] = max(0, self.sel[VIEWS[self.view]] - 10)

    def _draw(self, scr):
        scr.erase()
        h, w = scr.getmaxyx()
        with self._lock:
            snap = self.snap
        ch = snap["chain"] if snap else {}
        status = "refreshing…" if self.busy else (f"updated {snap['taken']}" if snap else "")
        title = (f" SHRINCSnet  height {ch.get('height', '?')}  peers {ch.get('peers', '?')}  "
                 f"{ch.get('version') or ''}  {status} ")
        self._put(scr, 0, 0, title.ljust(w), curses.A_REVERSE)
        x = 1
        for i, v in enumerate(VIEWS):
            label = f" {i + 1} {v} "
            self._put(scr, 1, x, label, curses.A_REVERSE | curses.A_BOLD if i == self.view else curses.A_NORMAL)
            x += len(label) + 1
        keys = " 1-5/Tab view  ↑↓ select  PgUp/PgDn  r refresh  q quit "
        self._put(scr, h - 1, 0, keys.ljust(w), curses.A_REVERSE)
        if self.error:
            self._put(scr, 3, 2, f"error: {self.error}", self.style["bad"])
        if snap is None:
            self._put(scr, 4, 2, "collecting from the node… (the first scan can take a few seconds)", self.style["dim"])
            scr.refresh()
            return
        view = VIEWS[self.view]
        if view == "Overview":
            for i, (text, style) in enumerate(overview_lines(snap)[: h - 4]):
                self._put(scr, 3 + i, 2, text, self.style.get(style, 0))
        else:
            self._draw_table(scr, snap, view, h, w)
        scr.refresh()

    def _draw_table(self, scr, snap, view, h, w):
        cols, rows, det, items = table(snap, view)
        detail_h = 8 if rows else 0
        list_h = max(3, h - 5 - detail_h - 1)
        self._put(scr, 3, 1, " " + "  ".join(f"{t:{a}{cw}}" for t, cw, a in cols), self.style["head"])
        if not rows:
            msg = {"Classical outputs": "no classical outputs: every coin is in a P2MR output",
                   "Lightning": "no channels: ./pqln open alice <peer node_id> SATS"}.get(view, "(none)")
            self._put(scr, 5, 3, msg, self.style["good"] if view == "Classical outputs" else self.style["dim"])
            return
        sel = min(self.sel[view], len(rows) - 1)
        self.sel[view] = sel
        top = self.top[view]
        if sel < top:
            top = sel
        elif sel >= top + list_h:
            top = sel - list_h + 1
        self.top[view] = top
        for i, r in enumerate(rows[top: top + list_h]):
            idx = top + i
            line = " " + "  ".join(f"{str(v)[:cw]:{a}{cw}}" for v, (_, cw, a) in zip(r, cols))
            attr = curses.A_REVERSE if idx == sel else self._row_style(view, items[idx])
            self._put(scr, 4 + i, 1, line.ljust(w - 2) if idx == sel else line, attr)
        if len(rows) > list_h:
            self._put(scr, 4 + list_h, 2, f"{top + 1}-{min(top + list_h, len(rows))} of {len(rows)}", self.style["dim"])
        y0 = h - 1 - detail_h
        self._put(scr, y0, 0, "─" * (w - 1), self.style["dim"])
        for i, text in enumerate(det(sel)[: detail_h - 1]):
            self._put(scr, y0 + 1 + i, 2, text, self.style["head"] if i == 0 else 0)

    def _row_style(self, view, item):
        if view == "Classical outputs":
            return self.style["bad"]
        if view == "P2MR outputs":
            return self.style["warn"] if item["group"] == "retired" or item["conf"] == 0 else self.style["good"]
        if view == "Addresses":
            return self.style["good"] if item["quantum_safe"] else self.style["warn"]
        if view == "Lightning":
            return self.style["good"] if item["state"] == "NORMAL" else self.style["dim"]
        return 0


def run(ctx, once=False, interval=60):
    if once:
        snap = Collector(ctx).collect()
        if ctx.as_json:
            return {k: v for k, v in snap.items()}  # cli prints it as JSON
        print(render_text(snap))
        return None
    Dashboard(ctx, interval).run()
    return None
