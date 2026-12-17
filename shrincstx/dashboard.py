"""Terminal dashboard (curses): the P2MR wallet, every P2MR output this repo holds, classical outputs in
bitcoind's bridge wallet, balances, addresses, and the pqln Lightning nodes and channels.

  ./stx dash                 interactive: 1-8 or Tab switch view, Up/Down select, r refresh, q quit
  ./stx dash --once          print one snapshot as text and exit
  ./stx --json dash --once   the snapshot as JSON

Actions (each asks for its input, shows exactly what it will do and waits for a yes):
  n new wallet   a new address   s send   p create PSBT   i import PSBT   o open channel
  c close channel   w withdraw a node's wallet   l new password-locked output   x new multisig output
  f fund the selected lock   Enter: actions for the selected row (spend a lock, sign a PSBT, …)   m: all actions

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
from . import actions as actions_mod
from . import pqwallet, psbt, report
from .keystore import KeystoreError
from .locks import common
from .locks.common import LockError
from .node import NodeError

VIEWS = ["Overview", "Wallets", "Locks", "P2MR outputs", "Classical outputs", "Lightning", "Addresses", "PSBTs"]


def views_for(cfg):
    """The installed app has no bitcoind wallet, so no classical outputs to show."""
    return [v for v in VIEWS if v != "Classical outputs"] if getattr(cfg, "app", False) else list(VIEWS)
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
        self.by_key = {lk.key_id("main"): lk for lk in locks if lk.type == pqwallet.LOCK_TYPE}
        self.wallet_spks = {lk.spk.hex(): lk for lk in locks if lk.type in common.WALLET_TYPES}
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

        snap["app"] = bool(getattr(cfg, "app", False))
        snap["classical"] = self._classical(errors)
        snap["addresses"] = self._addresses(locks, wallet, lightning, coins, errors)
        snap["wallets"] = self._wallets(locks, coins, errors)
        snap["locks"] = self._locks(locks, wallet, coins)
        snap["psbts"] = self._psbts(errors)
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
        name = lk.name
        wallet_of = None
        if lk.type == pqwallet.LOCK_TYPE:
            if pqwallet.is_active_wallet(lk):
                kind, group, wallet_of = "P2MR wallet", "wallet", name
            elif name.endswith(".next"):
                kind, group = "prepared rotation", "retired"
            else:
                kind, group = "retired wallet", "retired"
        elif lk.type == pqwallet.ADDR_TYPE:
            parent = getattr(self, "by_key", {}).get(lk.key_id("main"))
            idx = lk.data["params"].get("index")
            if parent is not None and pqwallet.is_active_wallet(parent):
                name, kind, group, wallet_of = parent.name, f"wallet address #{idx}", "wallet", parent.name
            else:
                name = parent.name if parent is not None else lk.data["params"].get("wallet", lk.name)
                kind, group = f"retired address #{idx}", "retired"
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
        if lk.type == pqwallet.ADDR_TYPE and lk.data["params"].get("label"):
            details.insert(0, f"label: {lk.data['params']['label']}")
        return {"name": name, "kind": kind, "group": group, "recovery_blocks": lk.data.get("recovery_blocks"),
                "lock_file": lk.path, "details": details, "wallet": wallet_of,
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
                "wallet": own.get("wallet"),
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
        if getattr(self.ctx.cfg, "app", False):
            return []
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
        spks = getattr(self, "wallet_spks", {})
        out = []
        for c in channels:
            close_to = self._close_to(c["_node"], c["channel_id"])
            ours = spks.get(close_to or "")
            if ours is not None and ours.type == pqwallet.ADDR_TYPE:
                ours = self.by_key.get(ours.key_id("main"), ours)
            out.append({
                "node": c["_node"], "peer": ids.get(c.get("peer_id"), (c.get("peer_id") or "?")[:12] + "…"),
                "channel_id": c["channel_id"], "state": c.get("state"), "proposal": c.get("proposal"),
                "capacity": c.get("capacity_sat") or 0, "local": (c.get("local_msat") or 0) // 1000,
                "remote": (c.get("remote_msat") or 0) // 1000, "htlcs": len(c.get("htlcs") or []),
                "funding": c.get("funding"),
                "funding_source": c.get("funding_source") or ("peer" if c.get("is_opener") is False else "?"),
                "close_to": (f"P2MR wallet ({ours.name})" if ours is not None
                             else close_to or f"{c['_node']}'s pqln wallet"),
                "close_to_wallet": ours.name if ours is not None else None,
                "peer_id": c.get("peer_id"),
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
        if getattr(self.ctx.cfg, "app", False):
            return rows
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

    def _wallets(self, locks, coins, errors):
        ks, out = self.ctx.keystore, []
        for w in pqwallet.wallets(self.ctx, locks):
            mine = [c for c in coins if c.get("wallet") == w.name]
            main = w.key_id("main")
            out.append({
                "name": w.name, "default": w.name == self.ctx.cfg.p2mr_wallet, "address": w.address,
                "kind": self._try(errors, "keystore", lambda: ks.kind(main), "?"), "main_key": main,
                "backup_key": w.key_id("backup"), "recovery_blocks": w.data["recovery_blocks"],
                "generation": w.data["params"].get("generation", 1),
                "counters_left": self._try(errors, "keystore", lambda: pqwallet.counters_left(ks, main)),
                "addresses": [(lk.address, lk.data["params"].get("index", 0), lk.data["params"].get("label", ""))
                              for lk in pqwallet.addresses(self.ctx, w, locks)],
                "confirmed": sum(c["sats"] for c in mine if c["conf"] > 0),
                "unconfirmed": sum(c["sats"] for c in mine if c["conf"] == 0),
                "coins": len(mine),
            })
        return out

    def _locks(self, locks, wallet, coins):
        """Password, multisig and attestation locks, with their coins and (multisig) pending request."""
        out = []
        for lk in locks:
            if lk.type in common.WALLET_TYPES:
                continue
            p, rb = lk.data["params"], lk.data.get("recovery_blocks")
            mine = sorted((c for c in coins if c["address"] == lk.address), key=lambda c: -c["sats"])
            if lk.type == "pwlock":
                policy = "password + owner sig" if p.get("variant") == "sig" else "password only (bare)"
            elif lk.type == "multisig":
                policy = f"holder + {p['threshold']} of {len(p['cosigners'])}"
            elif lk.type == "attest":
                policy = "vault key (attestations)"
            else:
                policy = lk.type
            deepest = max((c["conf"] for c in mine), default=0)
            if not mine or not rb:
                recovery = "-"
            elif deepest >= rb:
                recovery = "open"
            else:
                recovery = f"in {rb - deepest} blk"
            row = {"name": lk.name, "type": lk.type, "policy": policy, "address": lk.address,
                   "confirmed": sum(c["sats"] for c in mine if c["conf"] > 0),
                   "unconfirmed": sum(c["sats"] for c in mine if c["conf"] == 0),
                   "coins": len(mine), "recovery": recovery, "recovery_open": recovery == "open",
                   "stored_password": bool(p.get("password_secret")), "request": None, "lock_file": lk.path}
            pending = p.get("pending_psbt") if not lk.data["fundings"] else None
            details = [f"{c['outpoint']}  {c['sats']:,} sats  {c['conf']} conf" for c in mine] or (
                [f"funded by a PSBT not broadcast yet: {os.path.basename(pending)} (PSBTs view)"] if pending
                else ["no coins: f funds it"])
            rec = lk.data["keys"].get("recovery")
            if rec:
                details.append("leaf B: " + ("an outside key" if rec.get("external") else f"recovery key {rec['id']}"))
            if lk.type == "multisig":
                row["request"] = self._request(lk, mine)
                if row["request"]:
                    details.insert(0, row["request"]["text"])
            row["details"] = details + self._lock_owner(lk, wallet)["details"]
            out.append(row)
        return out

    def _request(self, lk, mine):
        path = os.path.join(os.path.dirname(lk.path), f"{lk.name}.request.json")
        try:
            with open(path) as f:
                req = json.load(f)
        except (OSError, ValueError):
            return None
        spent = [f"{s['txid']}:{s['vout']}" for s in req.get("spent_outputs", [])]
        live = bool(spent) and all(op in {c["outpoint"] for c in mine} for op in spent)
        n = len(actions_mod.Actions.request_signatures(lk, req))
        text = (f"signing request {req.get('txid', '?')[:16]}… leaf {req.get('leaf')}: {n} of "
                f"{req.get('threshold')} co-signature(s)" if live else
                f"old signing request {req.get('txid', '?')[:16]}… (its coin is spent or gone)")
        return {"path": path, "live": live, "signatures": n, "text": text}

    def _psbts(self, errors):
        out = []
        for path, ps in self._try(errors, "psbts", lambda: psbt.list_files(self.ctx.cfg), []) or []:
            row = {"file": path, "name": os.path.basename(path)}
            if isinstance(ps, str):
                row.update(status=ps, txid="", inputs=0, outputs=0, out_sats=0, fee=None, wallet="", lines=[ps])
            else:
                try:
                    d = psbt.describe(self.ctx, ps, check_node=False)
                    lines = psbt.lines(d)
                except Exception as e:  # noqa: BLE001  (a foreign PSBT must not break the dashboard)
                    d, lines = {"fee": None}, [f"cannot describe: {e}"]
                row.update(status=ps.status(), txid=ps.txid, inputs=len(ps.tx.vin), outputs=len(ps.tx.vout),
                           out_sats=sum(o.nValue for o in ps.tx.vout), fee=d.get("fee"),
                           wallet=ps.meta.get("wallet", ""), lines=lines)
            out.append(row)
        return out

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
    if view == "Wallets":
        cols = [("Wallet", 18, "<"), ("Key", 7, "<"), ("Confirmed", 14, ">"), ("Unconf.", 11, ">"), ("Coins", 5, ">"),
                ("Sigs left", 9, ">"), ("Addr", 4, ">"), ("Address", 64, "<")]
        items = snap.get("wallets", [])
        rows = [[w["name"] + (" *" if w["default"] else ""), w["kind"], _fmt(w["confirmed"]), _fmt(w["unconfirmed"]),
                 str(w["coins"]), str(w["counters_left"]), str(len(w["addresses"])), w["address"]] for w in items]

        def det(i):
            w = items[i]
            out = [f"P2MR wallet {w['name']}{' (default)' if w['default'] else ''}: "
                   f"{w['confirmed']:,} sats confirmed, {w['unconfirmed']:,} unconfirmed, in {w['coins']} coin(s)",
                   f"leaf A: {w['main_key']} ({w['kind']}), {w['counters_left']} stateful signature(s) left, "
                   f"generation {w['generation']}",
                   f"leaf B: {w['backup_key']} after {w['recovery_blocks']} blocks"]
            for addr, idx, label in w["addresses"]:
                out.append(f"  #{idx} {addr}" + (f"  ({label})" if label else "") + ("  main" if idx == 0 else ""))
            return out
        return cols, rows, det, items
    if view == "Locks":
        cols = [("Lock", 18, "<"), ("Type", 8, "<"), ("Policy", 24, "<"), ("Confirmed", 14, ">"), ("Unconf.", 11, ">"),
                ("Coins", 5, ">"), ("Recovery", 11, "<"), ("Address", 64, "<")]
        items = snap.get("locks", [])
        rows = [[x["name"], x["type"], x["policy"], _fmt(x["confirmed"]), _fmt(x["unconfirmed"]), str(x["coins"]),
                 x["recovery"], x["address"]] for x in items]

        def det(i):
            x = items[i]
            return [f"{x['type']} lock {x['name']}: {x['policy']}; {x['confirmed']:,} sats confirmed, "
                    f"{x['unconfirmed']:,} unconfirmed", f"address {x['address']}"] + x["details"]
        return cols, rows, det, items
    if view == "PSBTs":
        cols = [("File", 30, "<"), ("Status", 20, ">"), ("In", 3, ">"), ("Out", 3, ">"), ("Paid out", 14, ">"),
                ("Fee", 8, ">"), ("Wallet", 12, "<"), ("Txid", 66, "<")]
        items = snap.get("psbts", [])
        rows = [[r["name"], r["status"], str(r["inputs"]), str(r["outputs"]), _fmt(r["out_sats"]),
                 _fmt(r["fee"]) if r["fee"] is not None else "?", r["wallet"], r["txid"]] for r in items]

        def det(i):
            return items[i]["lines"]
        return cols, rows, det, items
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
                    f"close: c (or ./pqln close {c['node']} {c['channel_id'][:16]} [--to WALLET])"]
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
    row("P2MR wallets, confirmed", b["p2mr_wallet_confirmed"], "good")
    row("P2MR wallets, unconfirmed", b["p2mr_wallet_unconfirmed"])
    row("other P2MR locks (pwlock/attest/multisig)", b["locks"])
    row("retired wallets", b["retired_wallets"], "warn" if b["retired_wallets"] else None)
    row("pqln node wallets (P2MR)", b["pqln_wallets"])
    row("Lightning, local side of open channels", b["lightning_local"])
    L.append(("  " + "-" * 54, "dim"))
    row("quantum-safe total", b["quantum_safe"], "good")
    if not snap.get("app"):
        row("classical outputs (bitcoind wallet)", b["classical"], "bad" if b["classical"] else None)
    row("total", b["total"], "head")
    L.append(("", None))
    if w:
        L.append(("Main wallet (stx P2MR wallet)", "head"))
        L.append((f"  address     {w['address']}", None))
        L.append((f"  generation  {w['generation']}, key {w['main_key']} ({w['kind']}), "
                  f"{w['counters_left']} stateful signature(s) left", "warn" if (w['counters_left'] or 0) <= 10 else None))
        L.append((f"  recovery    leaf B: {w['backup_key']} after {w['recovery_blocks']} blocks", None))
        n = sum(1 for c in snap["p2mr"] if c.get("wallet") == w["name"])
        L.append((f"  coins       {n}", None))
        L.append(("", None))
    others = [x for x in snap.get("wallets", []) if not x["default"]]
    if others:
        L.append(("Other P2MR wallets", "head"))
        for x in others:
            L.append((f"  {x['name']:<16}{x['confirmed'] + x['unconfirmed']:>16,} sats  {x['coins']} coin(s), "
                      f"{x['counters_left']} signature(s) left  {x['address']}", None))
        L.append(("", None))
    lks = snap.get("locks", [])
    if lks:
        L.append(("Locks (P2MR: password, multisig, attest)", "head"))
        for x in lks:
            L.append((f"  {x['name']:<16}{x['confirmed'] + x['unconfirmed']:>16,} sats  {x['type']:<8} {x['policy']}",
                      None if x["coins"] else "dim"))
        L.append(("", None))
    ln = snap["lightning"]
    L.append(("Lightning (pqln)", "head"))
    if not ln["nodes"]:
        L.append(("  Lightning is off: m menu > Start the Lightning node" if snap.get("app")
                  else "  no pqln nodes: ./pqln start alice --proposal hashcover", "dim"))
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


def render_text(snap, views=VIEWS):
    out = [f"SHRINCSnet dashboard  (snapshot {snap['taken']})", ""]
    out += [t for t, _ in overview_lines(snap)]
    for view in views[1:]:
        cols, rows, _, _ = table(snap, view)
        out += ["", f"== {view} ({len(rows)})"]
        out.append("  " + "  ".join(f"{t:{a}{w}}" for t, w, a in cols).rstrip())
        for r in rows:
            out.append("  " + "  ".join(f"{str(v)[:w]:{a}{w}}" for v, (_, w, a) in zip(r, cols)).rstrip())
        if not rows:
            out.append("  (none)")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Modals: forms, confirmations, results and menus drawn over the views
# ---------------------------------------------------------------------------
KEY_ENTER = (10, 13, curses.KEY_ENTER)
KEY_BACK = (curses.KEY_BACKSPACE, 127, 8)
KEY_ESC = 27


class Modal:
    """Something the user must answer. A worker thread waits on `done`; a menu opened by a key press
    runs `callback` (on the UI thread) instead."""

    def __init__(self, title):
        self.title = title
        self.result = None
        self.done = threading.Event()
        self.callback = None

    def finish(self, result):
        self.result = result
        self.done.set()
        if self.callback:
            self.callback(result)


class TextModal(Modal):
    def __init__(self, title, lines, confirm=False, style=None):
        super().__init__(title)
        self.lines = [str(x) for x in lines] or [""]
        self.confirm = confirm
        self.style = style
        self.top = 0

    def footer(self):
        return " y confirm   n/Esc cancel   ↑↓ PgUp/PgDn scroll " if self.confirm else \
            " Enter/Esc close   ↑↓ PgUp/PgDn scroll "

    def handle(self, k, page):
        if k in (curses.KEY_DOWN, ord("j")):
            self.top = min(self.top + 1, max(0, len(self.lines) - page))
        elif k in (curses.KEY_UP, ord("k")):
            self.top = max(0, self.top - 1)
        elif k == curses.KEY_NPAGE:
            self.top = min(self.top + page, max(0, len(self.lines) - page))
        elif k == curses.KEY_PPAGE:
            self.top = max(0, self.top - page)
        elif self.confirm and k in (ord("y"), ord("Y")):
            return True, True
        elif self.confirm and k in (ord("n"), ord("N"), KEY_ESC, ord("q")):
            return True, False
        elif not self.confirm and (k in KEY_ENTER or k in (KEY_ESC, ord("q"), ord(" "))):
            return True, None
        return None


class MenuModal(Modal):
    def __init__(self, title, options):
        super().__init__(title)
        self.options = options  # [(label, value)]
        self.sel = 0

    def footer(self):
        return " ↑↓ choose   Enter run   Esc cancel "

    def handle(self, k, page):
        if k in (curses.KEY_DOWN, ord("j"), 9):
            self.sel = (self.sel + 1) % len(self.options)
        elif k in (curses.KEY_UP, ord("k"), curses.KEY_BTAB):
            self.sel = (self.sel - 1) % len(self.options)
        elif k in KEY_ENTER:
            return True, self.options[self.sel][1]
        elif k in (KEY_ESC, ord("q")):
            return True, None
        return None


class FormModal(Modal):
    def __init__(self, title, fields, values, error=None, intro=()):
        super().__init__(title)
        self.fields = fields
        self.values = {f.key: str(values.get(f.key, f.default) if values.get(f.key) is not None else "")
                       for f in fields}
        self.error = error
        self.intro = list(intro)
        self.idx = 0

    def footer(self):
        return " Enter next / submit on the last field   Tab ↑↓ move   ←→ change choice   Esc cancel "

    def handle(self, k, page):
        f = self.fields[self.idx]
        if k == KEY_ESC:
            return True, None
        if k in KEY_ENTER:
            if self.idx == len(self.fields) - 1:
                return True, dict(self.values)
            self.idx += 1
        elif k in (9, curses.KEY_DOWN):
            self.idx = (self.idx + 1) % len(self.fields)
        elif k in (curses.KEY_BTAB, curses.KEY_UP):
            self.idx = (self.idx - 1) % len(self.fields)
        elif f.kind == "choice":
            keys = [v for v, _ in f.choices]
            if k in (curses.KEY_RIGHT, curses.KEY_LEFT, ord(" ")) and keys:
                i = keys.index(self.values[f.key]) if self.values[f.key] in keys else 0
                self.values[f.key] = keys[(i + (-1 if k == curses.KEY_LEFT else 1)) % len(keys)]
        elif k in KEY_BACK:
            self.values[f.key] = self.values[f.key][:-1]
        elif k == 21:  # Ctrl-U clears the field
            self.values[f.key] = ""
        elif 32 <= k < 0x110000 and k not in (curses.KEY_LEFT, curses.KEY_RIGHT) and k < curses.KEY_MIN:
            self.values[f.key] += chr(k)
        return None


# ---------------------------------------------------------------------------
# curses UI
# ---------------------------------------------------------------------------
class ModalUI:
    """Modal dialogs drawn with curses for a worker thread that waits on them: the io interface of
    actions.Actions (form, confirm, show, choose, progress). Used by the dashboard and the setup wizard."""
    modal = None
    task_text = ""

    # -- the io interface of actions.Actions (called from the worker thread) --
    def _wait(self, modal):
        self.modal = modal
        modal.done.wait()
        return modal.result

    def form(self, title, fields, values=None, error=None, intro=()):
        return self._wait(FormModal(title, fields, values or {}, error, intro))

    def confirm(self, title, lines):
        return bool(self._wait(TextModal(title, lines, confirm=True)))

    def show(self, title, lines, style=None):
        self._wait(TextModal(title, lines, style=style))

    def choose(self, title, options):
        """A menu: options [(label, value)]; the chosen value, or None (Esc)."""
        return self._wait(MenuModal(title, options))

    def progress(self, text):
        self.task_text = text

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

    # -- modal drawing --
    def _box(self, scr, h, w, title, body, footer, width=None, attr_title=None):
        bw = max(20, min(width or (w - 4), w - 2))
        bh = min(h - 2, len(body) + 4)
        y0, x0 = max(1, (h - bh) // 2), max(0, (w - bw) // 2)
        for y in range(bh):
            self._put(scr, y0 + y, x0, " " * bw, 0)
        self._put(scr, y0, x0, "┌" + "─" * (bw - 2) + "┐", 0)
        self._put(scr, y0, x0 + 2, f" {title} "[: bw - 4], attr_title or self.style["head"])
        for y in range(1, bh - 1):
            self._put(scr, y0 + y, x0, "│", 0)
            self._put(scr, y0 + y, x0 + bw - 1, "│", 0)
        self._put(scr, y0 + bh - 1, x0, "└" + "─" * (bw - 2) + "┘", 0)
        self._put(scr, y0 + bh - 1, x0 + 2, footer[: bw - 4], curses.A_REVERSE)
        for i, (text, attr) in enumerate(body[: bh - 4]):
            self._put(scr, y0 + 2 + i, x0 + 2, str(text)[: bw - 4], attr)
        return y0, x0, bw, bh

    def _draw_modal(self, scr, m, h, w):
        if isinstance(m, TextModal):
            page = max(1, h - 10)
            body = [(t, 0) for t in m.lines[m.top: m.top + page]]
            if len(m.lines) > page:
                body.append((f"  … lines {m.top + 1}-{min(m.top + page, len(m.lines))} of {len(m.lines)}",
                             self.style["dim"]))
            width = max(len(t) for t in m.lines[:200]) + 6
            st = self.style.get(m.style) if m.style else None
            self._box(scr, h, w, m.title, body, m.footer(), width=max(60, width), attr_title=st)
        elif isinstance(m, MenuModal):
            body = [(f" {label} ", curses.A_REVERSE if i == m.sel else 0) for i, (label, _) in enumerate(m.options)]
            self._box(scr, h, w, m.title, body, m.footer(), width=max(50, max(len(o[0]) for o in m.options) + 8))
        elif isinstance(m, FormModal):
            lw = max(len(f.label) for f in m.fields) + 2
            bw = min(w - 2, 110)
            vw = max(10, bw - lw - 8)
            body = [(t, self.style["dim"]) for t in m.intro]
            if m.intro:
                body.append(("", 0))
            for i, f in enumerate(m.fields):
                v = m.values[f.key]
                if f.kind == "choice":
                    label = dict(f.choices).get(v, v)
                    shown = f"◀ {label} ▶" if i == m.idx else f"  {label}"
                else:
                    if f.kind == "secret":
                        v = "•" * len(v)
                    shown = (v[-(vw - 2):] if len(v) > vw - 2 else v) + ("█" if i == m.idx else "")
                attr = curses.A_REVERSE if i == m.idx else 0
                body.append((f"{f.label:>{lw}}  {shown}", attr))
            body.append(("", 0))
            cur = m.fields[m.idx]
            body.append((cur.hint or ("←/→ or space changes the choice" if cur.kind == "choice" else ""),
                         self.style["dim"]))
            if m.error:
                body.append((f"! {m.error}", self.style["bad"]))
            self._box(scr, h, w, m.title, body, m.footer(), width=bw)


class Dashboard(ModalUI):
    def __init__(self, ctx, interval=60):
        self.ctx = ctx
        self.views = views_for(ctx.cfg)
        if ctx.keystore.exists() and ctx.keystore.encrypted:
            from .keystore import Keystore
            Keystore.password_hook = self._ask_password
            mins = ctx.cfg.setting("SHRINCSNET_LOCK_MINUTES", "15")
            Keystore.idle_seconds = int(mins) * 60 if str(mins).isdigit() and int(mins) > 0 else None
        self.collector = Collector(ctx)
        self.actions = actions_mod.Actions(ctx, self)
        self.interval = interval
        self.snap = None
        self.busy = False
        self.error = None
        self.view = 0
        self.sel = {v: 0 for v in self.views}
        self.top = {v: 0 for v in self.views}
        self.modal = None
        self.task = None       # name of the running action
        self.task_text = ""
        self.flash = ("", 0.0)
        self._lock = threading.Lock()
        self._wake = threading.Event()

    def _ask_password(self):
        """The keystore's password_hook: a form, but only from an action's worker thread (the drawing
        thread must never wait for a form it draws itself; the refresher never needs secrets)."""
        if not self.task or threading.current_thread() is threading.main_thread():
            return None
        from .actions import Field
        tries = getattr(self, "_pw_tries", 0)
        got = self.form("Unlock the keystore", [Field("password", "Password", kind="secret")],
                        error="wrong password" if tries else None, intro=[f"{self.task} needs your keys."])
        if got is None:
            self._pw_tries = 0
            return None
        self._pw_tries = 0 if self.ctx.keystore.check_password(got["password"]) else tries + 1
        return got["password"]

    # -- running actions --
    def _start(self, label, fn, *args):
        if self.task:
            self._say(f"busy: {self.task}")
            return
        self.task, self.task_text = label, "…"
        threading.Thread(target=self._worker, args=(label, fn, args), daemon=True).start()

    def _worker(self, label, fn, args):
        try:
            res = fn(*args)
            if res:
                self.show(res.get("title", label), report.lines(res), style="good")
        except actions_mod.Cancelled:
            self._say(f"{label}: cancelled")
        except Exception as e:  # noqa: BLE001  (show every failure; the UI keeps running)
            self.show(f"{label} failed", [f"{type(e).__name__}: {e}"], style="bad")
        finally:
            self.task, self.task_text = None, ""
            self._wake.set()  # refresh: balances, channels and PSBTs changed

    def _say(self, text):
        self.flash = (text, time.time())

    # -- what the keys act on --
    def _current(self):
        with self._lock:
            snap = self.snap
        view = self.views[self.view]
        if snap is None or view == "Overview":
            return view, None
        _, rows, _, items = table(snap, view)
        if not rows:
            return view, None
        return view, items[min(self.sel[view], len(items) - 1)]

    def _wallet_hint(self):
        view, item = self._current()
        if item is None:
            return None
        if view == "Wallets":
            return item["name"]
        if view == "P2MR outputs":
            return item.get("wallet")
        return None

    def _channel(self):
        view, item = self._current()
        return item if view == "Lightning" else None

    def _global_menu(self):
        A, w = self.actions, self._wallet_hint()
        opts = [("n  New quantum-safe wallet", ("new wallet", A.new_wallet)),
                ("a  New receive address", ("new address", A.new_address, w)),
                ("s  Send (sign and broadcast now)", ("send", A.send, w)),
                ("p  Create a PSBT (sign later)", ("create PSBT", A.psbt_create, w)),
                ("i  Import a PSBT", ("import PSBT", A.psbt_import)),
                ("l  New password-locked output", ("new password lock", A.new_pwlock, w)),
                ("x  New multisig output", ("new multisig", A.new_multisig, w)),
                ("o  Open a Lightning channel", ("open channel", A.ln_open)),
                ("w  Move a node's wallet coins to a P2MR wallet", ("withdraw", A.ln_withdraw))]
        if not getattr(self.ctx.cfg, "app", False):
            opts.append(("   Sweep classical coins into a P2MR wallet", ("sweep", A.sweep_classical)))
        ch = self._channel()
        if ch:
            opts.insert(8, ("c  Close the selected channel", ("close channel", A.ln_close, ch)))
        ks = self.ctx.keystore
        if ks.exists() and ks.encrypted:
            opts += [("u  Unlock the keystore" if ks.is_locked else "L  Lock the keystore now",
                      ("unlock", A.unlock) if ks.is_locked else ("lock", A.lock_keystore)),
                     ("   Change the keystore password", ("change password", A.change_password))]
        if ks.exists() and ks.has_master():
            opts.append(("   Show the recovery phrase", ("recovery phrase", A.show_words)))
        opts.insert(0, ("   Claim test coins from the faucet", ("faucet", A.faucet_claim, w)))
        if getattr(self.ctx.cfg, "app", False):
            ln_on = bool(pqln_mod._pid(pqln_mod.APP_NODE))
            opts += [("   Stop the Lightning node" if ln_on else "   Start the Lightning node",
                      ("lightning", A.ln_stop_app if ln_on else A.ln_start_app)),
                     ("   Export an encrypted backup (locks, channels)", ("export backup", A.export_backup)),
                     ("   Node status", ("node status", A.node_status)),
                     ("   Stop the node", ("stop node", A.node_stop))]
        return opts

    def _context_menu(self):
        view, item = self._current()
        A = self.actions
        if item is None:
            return "Actions", self._global_menu()
        if view == "PSBTs":
            p = item["file"]
            opts = [("Show (with base64)", ("show PSBT", A.psbt_show, p))]
            if item["status"] not in ("broadcast", "ready to broadcast"):
                opts.append(("Sign with this keystore", ("sign PSBT", A.psbt_sign, p)))
            if item["status"] == "ready to broadcast":
                opts.append(("Broadcast", ("broadcast PSBT", A.psbt_broadcast, p)))
            opts.append(("Delete the file", ("delete PSBT", A.psbt_delete, p)))
            return f"PSBT {item['name']}", opts
        if view == "Locks":
            return f"{item['type']} lock {item['name']}", self._lock_menu(item)
        if view == "Lightning":
            return f"Channel {item['channel_id'][:16]}…", [
                ("Close (cooperative or force; choose where the funds go)", ("close channel", A.ln_close, item)),
                ("Open another channel", ("open channel", A.ln_open, item["node"])),
                (f"Move node {item['node']}'s wallet coins to a P2MR wallet", ("withdraw", A.ln_withdraw, item["node"]))]
        if view == "Classical outputs":
            return "Classical outputs", [("Sweep them into a P2MR wallet", ("sweep", A.sweep_classical))]
        w = self._wallet_hint()
        if w:
            return f"Wallet {w}", [("Send (sign and broadcast now)", ("send", A.send, w)),
                                   ("Create a PSBT", ("create PSBT", A.psbt_create, w)),
                                   ("New receive address", ("new address", A.new_address, w))]
        return "Actions", self._global_menu()

    def _lock_menu(self, x):
        A, name, opts = self.actions, x["name"], []
        has = x["coins"] > 0
        if x["type"] == "pwlock" and has:
            opts.append(("Spend with the password (leaf A)", ("spend password lock", A.pwlock_spend, name)))
            opts.append(("Owner takes it back (leaf B)" + ("" if x["recovery_open"] else f", {x['recovery']}"),
                         ("recover password lock", A.pwlock_recover, name)))
        if x["type"] == "multisig":
            req = x.get("request")
            if req and req["live"]:
                opts.append((f"Continue the signing request ({req['signatures']} co-signature(s))",
                             ("multisig request", A.multisig_continue, name)))
            if has:
                opts.append(("Spend: new signing request, co-sign, finalize", ("spend multisig", A.multisig_spend, name)))
        opts.append(("Fund it from a P2MR wallet", ("fund lock", A.fund_lock, name)))
        if x["type"] == "attest":
            opts.append((f"(attest from the command line: stx attest attest {name} --text …)", None))
        opts += [("New password-locked output", ("new password lock", A.new_pwlock)),
                 ("New multisig output", ("new multisig", A.new_multisig))]
        return [o for o in opts if o[1] is not None] + [o for o in opts if o[1] is None]

    def _menu(self, title, options):
        m = MenuModal(title, options)
        m.callback = lambda v: v and self._start(v[0], *v[1:])  # an info line (value None) does nothing
        self.modal = m

    def _hotkey(self, k):
        A, w = self.actions, self._wallet_hint()
        keys = {ord("n"): ("new wallet", A.new_wallet), ord("a"): ("new address", A.new_address, w),
                ord("s"): ("send", A.send, w), ord("p"): ("create PSBT", A.psbt_create, w),
                ord("i"): ("import PSBT", A.psbt_import), ord("o"): ("open channel", A.ln_open),
                ord("w"): ("withdraw", A.ln_withdraw),
                ord("l"): ("new password lock", A.new_pwlock, w), ord("x"): ("new multisig", A.new_multisig, w),
                ord("u"): ("unlock", A.unlock), ord("L"): ("lock", A.lock_keystore)}
        if k in keys:
            self._start(keys[k][0], *keys[k][1:])
            return True
        if k == ord("c"):
            ch = self._channel()
            if ch:
                self._start("close channel", A.ln_close, ch)
            else:
                self._say(f"select a channel in the Lightning view ({self.views.index('Lightning') + 1}) first")
            return True
        if k == ord("f"):
            view, item = self._current()
            if view == "Locks" and item:
                self._start("fund lock", A.fund_lock, item["name"])
            else:
                self._say(f"select a lock in the Locks view ({self.views.index('Locks') + 1}) first")
            return True
        if k in KEY_ENTER:
            self._menu(*self._context_menu())
            return True
        if k == ord("m"):
            self._menu("Actions", self._global_menu())
            return True
        return False

    # -- main loop --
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
        os.environ.setdefault("ESCDELAY", "25")  # Esc closes a form at once
        threading.Thread(target=self._refresher, daemon=True).start()
        curses.wrapper(self._main)

    def _main(self, scr):
        curses.curs_set(0)
        self._colors()
        scr.timeout(250)
        scr.keypad(True)
        while True:
            self._draw(scr)
            k = scr.getch()
            if k == -1:
                continue
            m = self.modal
            if m is not None:
                h, _ = scr.getmaxyx()
                r = m.handle(k, max(1, h - 10))
                if r:
                    self.modal = None
                    m.finish(r[1])
                continue
            if k == ord("q"):
                if self.task:
                    self._say(f"{self.task} is running; wait for it to finish (Ctrl-C quits anyway)")
                    continue
                return
            if k in (ord("r"), ord("R")):
                self._wake.set()
            elif k in (9, curses.KEY_RIGHT):
                self.view = (self.view + 1) % len(self.views)
            elif k in (curses.KEY_BTAB, curses.KEY_LEFT):
                self.view = (self.view - 1) % len(self.views)
            elif ord("1") <= k <= ord(str(len(self.views))):
                self.view = k - ord("1")
            elif k in (curses.KEY_DOWN, ord("j")):
                self.sel[self.views[self.view]] += 1
            elif k in (curses.KEY_UP, ord("k")):
                self.sel[self.views[self.view]] = max(0, self.sel[self.views[self.view]] - 1)
            elif k == curses.KEY_NPAGE:
                self.sel[self.views[self.view]] += 10
            elif k == curses.KEY_PPAGE:
                self.sel[self.views[self.view]] = max(0, self.sel[self.views[self.view]] - 10)
            elif self.task:
                self._say(f"busy: {self.task}")
            else:
                self._hotkey(k)

    FOOTERS = {
        "Wallets": "n new wallet  a address  s send  p PSBT",
        "Locks": "l password lock  x multisig  f fund  Enter spend",
        "P2MR outputs": "s send  p PSBT  a address",
        "Classical outputs": "Enter sweep into P2MR",
        "Lightning": "o open  c close  w withdraw node wallet",
        "Addresses": "a new address  n new wallet",
        "PSBTs": "p create  i import  Enter sign/broadcast",
        "Overview": "n wallet  a address  s send  p PSBT  l/x lock  o channel",
    }

    def _draw(self, scr):
        scr.erase()
        h, w = scr.getmaxyx()
        with self._lock:
            snap = self.snap
        ch = snap["chain"] if snap else {}
        status = "refreshing…" if self.busy else (f"updated {snap['taken']}" if snap else "")
        ks = self.ctx.keystore
        lock = ("  keystore locked (u)" if ks.is_locked else "  unlocked (L locks)") if ks.exists() and ks.encrypted else ""
        sync = (f"  syncing {ch.get('height', 0)}/{ch.get('headers', 0)}" if ch.get("syncing") else "")
        title = (f" SHRINCSnet  height {ch.get('height', '?')}  peers {ch.get('peers', '?')}  "
                 f"{ch.get('version') or ''}{sync}{lock}  {status} ")
        self._put(scr, 0, 0, title.ljust(w), curses.A_REVERSE)
        x = 1
        for i, v in enumerate(self.views):
            label = f" {i + 1} {v} "
            self._put(scr, 1, x, label, curses.A_REVERSE | curses.A_BOLD if i == self.view else curses.A_NORMAL)
            x += len(label) + 1
        view = self.views[self.view]
        keys = f" {self.FOOTERS.get(view, '')}  │  Enter actions  m menu  Tab view  r refresh  q quit "
        self._put(scr, h - 1, 0, keys.ljust(w), curses.A_REVERSE)
        text, at = self.flash
        if text and time.time() - at < 5:
            self._put(scr, h - 2, 1, f" {text} ", self.style["warn"] | curses.A_REVERSE)
        if self.error:
            self._put(scr, 3, 2, f"error: {self.error}", self.style["bad"])
        if snap is None:
            self._put(scr, 4, 2, "collecting from the node… (the first scan can take a few seconds)", self.style["dim"])
        elif view == "Overview":
            for i, (t, style) in enumerate(overview_lines(snap)[: h - 5]):
                self._put(scr, 3 + i, 2, t, self.style.get(style, 0))
        else:
            self._draw_table(scr, snap, view, h, w)
        if self.modal is not None:
            self._draw_modal(scr, self.modal, h, w)
        elif self.task:
            spin = "|/-\\"[int(time.time() * 4) % 4]
            self._box(scr, h, w, f"{self.task} {spin}", [(self.task_text or "working…", 0)],
                      " please wait ", width=min(w - 4, max(50, len(self.task_text) + 6)))
        scr.refresh()

    def _draw_table(self, scr, snap, view, h, w):
        cols, rows, det, items = table(snap, view)
        detail_h = 9 if rows else 0
        list_h = max(3, h - 6 - detail_h - 1)
        self._put(scr, 3, 1, " " + "  ".join(f"{t:{a}{cw}}" for t, cw, a in cols), self.style["head"])
        if not rows:
            msg = {"Classical outputs": "no classical outputs: every coin is in a P2MR output",
                   "Lightning": "no channels: o opens one (funded from a P2MR wallet)",
                   "PSBTs": "no PSBTs yet: p creates one from a P2MR wallet, i imports one",
                   "Locks": "no locks yet: l makes a password-locked output, x a multisig one"}.get(view, "(none)")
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
        y0 = h - 2 - detail_h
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
        if view == "Wallets":
            return self.style["warn"] if (item["counters_left"] or 0) <= 10 else self.style["good"]
        if view == "Locks":
            return self.style["good"] if item["confirmed"] else self.style["warn"] if item["unconfirmed"] else self.style["dim"]
        if view == "PSBTs":
            return {"broadcast": self.style["dim"], "ready to broadcast": self.style["good"]}.get(item["status"], 0)
        return 0


def run(ctx, once=False, interval=60):
    if once:
        snap = Collector(ctx).collect()
        if ctx.as_json:
            return {k: v for k, v in snap.items()}  # cli prints it as JSON
        print(render_text(snap, views_for(ctx.cfg)))
        return None
    Dashboard(ctx, interval).run()
    return None
