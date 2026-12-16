"""The dashboard's actions, independent of curses: each one asks for input through `io`, shows what it
will do, waits for a yes, does it, and returns a result (as the command line prints it).

io is any object with
    form(title, fields, values, error, intro) -> {key: text} or None (cancelled)
    confirm(title, lines) -> bool
    show(title, lines)
    progress(text)
so the same flows run in the curses dashboard and in tests.

Everything moves coins only between quantum-safe outputs unless the user types another address:
wallets, addresses, change and channel funding are P2MR; a close or a withdrawal goes to a P2MR wallet
(or the node's own P2MR wallet); a payment to a non-P2MR address is flagged before it is signed."""
from dataclasses import dataclass, field

from . import pqln, pqwallet, psbt
from .keystore import CounterMoved, KeystoreError
from .locks import common
from .locks.common import LockError, Payment
from .node import NodeError

ERRORS = (LockError, NodeError, KeystoreError, pqln.PqlnError, ValueError, RuntimeError, OSError)


@dataclass
class Field:
    key: str
    label: str
    default: str = ""
    kind: str = "text"               # text | int | float | choice
    choices: list = field(default_factory=list)  # [(value, label)] for kind "choice"
    hint: str = ""


class Cancelled(Exception):
    pass


class Actions:
    def __init__(self, ctx, io):
        self.ctx, self.io = ctx, io

    # ---------------------------------------------------------------- helpers
    def _ask(self, title, fields, check, intro=()):
        """Show the form until check(values) returns; its result, or Cancelled."""
        values, error = {f.key: f.default for f in fields}, None
        while True:
            got = self.io.form(title, fields, values=values, error=error, intro=list(intro))
            if got is None:
                raise Cancelled()
            values = got
            try:
                return check({k: (v.strip() if isinstance(v, str) else v) for k, v in got.items()})
            except ERRORS as e:
                error = str(e)

    def _confirm(self, title, lines):
        if not self.io.confirm(title, lines):
            raise Cancelled()

    def _wallet_field(self, default=None, key="wallet", label="Wallet"):
        ws = pqwallet.wallets(self.ctx)
        if not ws:
            raise LockError("no P2MR wallet yet: stx wallet init (or n: new wallet)")
        names = [w.name for w in ws]
        choices = [(w.name, w.name + (" (default)" if w.name == self.ctx.cfg.p2mr_wallet else "")) for w in ws]
        return Field(key, label, default if default in names else names[0], "choice", choices)

    def _wctx(self, name):
        return pqwallet.ctx_for(self.ctx, name)

    @staticmethod
    def _int(text, what, minimum=1):
        try:
            v = int(str(text).replace(",", "").replace("_", ""))
        except ValueError:
            raise ValueError(f"{what}: a whole number") from None
        if v < minimum:
            raise ValueError(f"{what}: at least {minimum:,}")
        return v

    @staticmethod
    def _rate(text):
        try:
            r = float(text)
        except ValueError:
            raise ValueError("fee rate: a number of sat/vB") from None
        if not 1 <= r <= 1000:
            raise ValueError("fee rate: 1 to 1000 sat/vB (1 is the minimum relay rate)")
        return r

    def _owners(self):
        return {bytes(lk.spk): lk for lk in common.all_locks(self.ctx.cfg)}

    def _output_lines(self, tx, labels, owners):
        out = []
        for n, o in enumerate(tx.vout):
            spk = bytes(o.scriptPubKey)
            lk = owners.get(spk)
            addr = psbt.address_of_spk(spk)
            whose = f"  [{lk.name}]" if lk else ""
            warn = "" if spk[:1] == b"\x6a" or common.is_p2mr_spk(spk) else "  !! NOT quantum-safe (not P2MR)"
            lbl = labels[n] if n < len(labels) and labels[n] and not lk else ""
            out.append(f"  #{n} {o.nValue:>13,} sats -> {addr}{whose}{warn}" + (f"  ({lbl})" if lbl and lbl != addr else ""))
        return out

    def _plan_lines(self, wctx, plan, header):
        ks, kid = wctx.keystore, plan["key_id"]
        ctrs = [("stateless" if c is None else str(c)) for c in plan["counters"]]
        lines = list(header) + [f"inputs ({len(plan['coins'])}), signed by {kid}, counter(s) {', '.join(ctrs)}:"]
        lines += [f"  {u.outpoint[:20]}…:{u.vout}  {u.sats:>13,} sats  {u.lock.name if u.lock else ''}  "
                  f"({u.confirmations} conf)" for u in plan["coins"]]
        lines.append("outputs:")
        lines += self._output_lines(plan["tx"], plan["labels"], self._owners())
        lines.append(f"fee {plan['fee']:,} sats ({plan['fee'] / plan['tx'].get_vsize():.2f} sat/vB before signatures)")
        left = pqwallet.counters_left(ks, kid) - len(plan["coins"])
        lines.append(f"after this: {max(left, 0)} stateful signature(s) left on {kid}")
        return lines

    def _payment(self, title, wallet, note_field=False):
        fields = [self._wallet_field(wallet, label="From wallet"),
                  Field("to", "Pay to (address)", hint="tb1z… stays quantum-safe; other addresses are flagged"),
                  Field("sats", "Amount (sats)", kind="int"),
                  Field("op_return", "OP_RETURN text (optional)"),
                  Field("fee_rate", "Fee rate (sat/vB)", "1", "float")]
        if note_field:
            fields.append(Field("note", "Note kept in the PSBT (optional)"))

        def check(v):
            if not v["to"]:
                raise ValueError("enter the address to pay")
            wctx = self._wctx(v["wallet"])
            spk = wctx.node.address_spk(v["to"])
            sats = self._int(v["sats"], "amount", common.DUST_LIMIT)
            trailing = []
            if v["op_return"]:
                data = v["op_return"].encode()
                if len(data) > 80:
                    raise ValueError(f"OP_RETURN text is {len(data)} bytes; at most 80")
                trailing = [common.op_return_output(data)]
            return wctx, [Payment(spk, sats, v["to"])], trailing, self._rate(v["fee_rate"]), v.get("note", "")
        return self._ask(title, fields, check)

    # ---------------------------------------------------------------- wallets
    def new_wallet(self):
        def check(v):
            name = v["name"]
            if not pqwallet.NAME_RE.match(name):
                raise ValueError("name: a letter, then up to 31 letters, digits, '-' or '_'")
            if common.Lock.exists(self.ctx.cfg, name):
                raise ValueError(f"a wallet or lock named {name} exists already")
            return name, v["kind"] == "hybrid", self._int(v["recovery"], "recovery delay", 1)
        name, hybrid, rb = self._ask("New quantum-safe wallet", [
            Field("name", "Name", hint="e.g. savings"),
            Field("kind", "Key type", "shrincs", "choice",
                  [("shrincs", "SHRINCS (type 0x01, hash-based only)"),
                   ("hybrid", "hybrid (type 0x07: SHRINCS + P-521 + secp256k1)")]),
            Field("recovery", "Recovery delay (blocks, leaf B)", str(common.DEFAULT_RECOVERY_BLOCKS), "int"),
        ], check, intro=["A P2MR wallet: leaf A spends with a new main key, leaf B with a new backup key",
                         "after the recovery delay. Both keys are SHRINCS (hash-based) and new."])
        self.io.progress("generating two SHRINCS keys (a second or two)…")
        return pqwallet.create_wallet(self.ctx, name, hybrid=hybrid, recovery_blocks=rb)

    def new_address(self, wallet=None):
        name, label = self._ask("New receive address", [
            self._wallet_field(wallet), Field("label", "Label (optional)")],
            lambda v: (v["wallet"], v["label"]),
            intro=["Same keys and backup as the wallet; only the address changes (a third, never-spent leaf)."])
        wctx = self._wctx(name)
        return pqwallet.new_address(wctx, label=label)

    def send(self, wallet=None):
        wctx, payments, trailing, rate, _ = self._payment("Send from a P2MR wallet", wallet)
        for _attempt in range(3):
            plan = pqwallet.plan_pay(wctx, payments, trailing=trailing, fee_rate=rate)
            self._confirm("Sign and broadcast?", self._plan_lines(
                wctx, plan, [f"from P2MR wallet ({plan['lock'].name}); change returns to it"]))
            self.io.progress("signing with SHRINCS and checking with the node…")
            try:
                return pqwallet.sign_plan(wctx, plan, title=f"sent from P2MR wallet ({plan['lock'].name})")
            except CounterMoved:
                continue  # another process signed with this key: re-plan the fee and ask again
        raise LockError("the wallet key kept being used by another process; try again")

    def sweep_classical(self):
        """Move every coin of bitcoind's (classical, not quantum-safe) wallet into a P2MR wallet."""
        bal = self.ctx.node.wallet_call("getbalances")["mine"]
        if bal["trusted"] <= 0:
            raise LockError(f"bitcoind wallet {self.ctx.cfg.wallet} has no confirmed coins to sweep"
                            + (f" ({bal['untrusted_pending']} BTC still unconfirmed)" if bal["untrusted_pending"] else ""))
        name, rate = self._ask("Sweep classical coins into P2MR", [
            self._wallet_field(label="Into wallet"), Field("fee_rate", "Fee rate (sat/vB)", "1", "float")],
            lambda v: (v["wallet"], self._rate(v["fee_rate"])),
            intro=[f"bitcoind wallet {self.ctx.cfg.wallet} holds {bal['trusted']} BTC in classical outputs",
                   "(tb1q/tb1p: secp256k1 keys a quantum computer could break)."])
        wctx = self._wctx(name)
        self._confirm("Sweep?", [f"send all {bal['trusted']} BTC (minus the fee) from bitcoind wallet "
                                 f"{self.ctx.cfg.wallet} to P2MR wallet ({name})",
                                 f"{common.wallet_lock(wctx).address}", "bitcoind signs it (sendall), no change output"])
        self.io.progress("sweeping with sendall…")
        return pqwallet.sweep_node_wallet(wctx, rate)

    # ---------------------------------------------------------------- PSBTs
    def psbt_delete(self, path):
        import os
        ps, path = psbt.load(self.ctx.cfg, path)
        self._confirm("Delete this PSBT file?", [path, f"status: {ps.status()}",
                                                 "a PSBT holds no secrets; deleting it signs or cancels nothing"])
        os.remove(path)
        return {"title": "PSBT deleted", "file": path}

    def psbt_create(self, wallet=None):
        wctx, payments, trailing, rate, note = self._payment("Create a quantum-safe PSBT", wallet, note_field=True)
        ps, plan = psbt.create(wctx, payments, trailing=trailing, fee_rate=rate, note=note)
        path = psbt.save(self.ctx.cfg, ps)
        return {"title": "PSBT created (nothing signed, no counter used)", "file": path,
                "summary": psbt.lines(psbt.describe(wctx, ps, check_node=False)),
                "base64": f"{len(ps.to_base64())} characters, in the file",
                "next": ["PSBTs view: Enter on it to sign, then broadcast",
                         f"or: stx psbt sign {path} --broadcast"]}

    def psbt_import(self):
        def check(v):
            ps, path = psbt.load(self.ctx.cfg, v["text"])
            return ps, path
        ps, path = self._ask("Import a PSBT", [Field("text", "PSBT (base64) or file path")], check,
                             intro=["Paste a base64 PSBT, or give the path of a .psbt file."])
        saved = psbt.save(self.ctx.cfg, ps)
        return {"title": "PSBT imported", "file": saved, "summary": psbt.lines(psbt.describe(self.ctx, ps))}

    def psbt_show(self, path):
        ps, _ = psbt.load(self.ctx.cfg, path)
        self.io.show(f"PSBT {ps.txid[:16]}…", psbt.lines(psbt.describe(self.ctx, ps)) + ["", f"file {path}",
                     "base64:", ps.to_base64()])

    def psbt_sign(self, path):
        ps, path = psbt.load(self.ctx.cfg, path)
        d = psbt.describe(self.ctx, ps)
        mine = [r for r in d["inputs"] if r.get("key")]
        if not mine:
            raise LockError("nothing to sign here: no unsigned input uses a key in this keystore")
        self._confirm("Sign this PSBT?", psbt.lines(d) + [
            "", f"signing uses {len(mine)} SHRINCS counter(s), even if the PSBT is never broadcast"])
        self.io.progress("checking inputs with the node and signing…")
        res = psbt.sign(self.ctx, ps)
        res["file"] = psbt.save(self.ctx.cfg, ps, path)
        if ps.signed_count() == len(ps.tx.vin) and self.io.confirm(
                "Broadcast it now?", [f"every input is signed: txid {ps.txid}",
                                      "it will be checked with testmempoolaccept first"]):
            b = self._broadcast(ps, path)
            res.update({k: v for k, v in b.items() if k != "title"})
            res["title"] += " and " + b["title"]
        return res

    def _broadcast(self, ps, path):
        self.io.progress("checking with testmempoolaccept and broadcasting…")
        res = psbt.broadcast(self.ctx, ps)
        if path:
            psbt.save(self.ctx.cfg, ps, path)
        return res

    def psbt_broadcast(self, path):
        ps, path = psbt.load(self.ctx.cfg, path)
        d = psbt.describe(self.ctx, ps)
        ps.extract()  # every input signed, else a clear error
        self._confirm("Broadcast this transaction?", psbt.lines(d))
        return self._broadcast(ps, path)

    # ---------------------------------------------------------------- Lightning
    def _running_nodes(self):
        names = [n for n in pqln.node_names() if pqln._pid(n)]
        if not names:
            raise pqln.PqlnError("no pqln node is running: ./pqln start alice --proposal hashcover")
        return names

    def _dest_choices(self, node, current_label=None):
        out = []
        if current_label is not None:
            out.append(("", f"keep: {current_label}"))
        out += [(w.name, f"P2MR wallet ({w.name})") for w in pqwallet.wallets(self.ctx)]
        out.append(("node", f"node {node}'s own P2MR wallet"))
        return out

    def ln_open(self, node=None):
        names = self._running_nodes()
        node = node if node in names else names[0]
        peers = [n for n in names if n != node] or names
        ws = pqwallet.wallets(self.ctx)
        dests = [("=funding", "the funding wallet")] + [(w.name, f"P2MR wallet ({w.name})") for w in ws] + \
                [("node", "the node's own P2MR wallet")]

        def check(v):
            if v["node"] == (v["peer_id"] or v["peer"]):
                raise ValueError("a node cannot open a channel with itself")
            wctx = self._wctx(v["wallet"])
            close_to = v["wallet"] if v["close_to"] == "=funding" else v["close_to"]
            op = pqln.plan_open(wctx, v["node"], v["peer_id"] or v["peer"],
                                self._int(v["sats"], "capacity", 20_000), self._rate(v["fee_rate"]), close_to)
            return wctx, op
        wctx, op = self._ask("Open a Lightning channel", [
            Field("node", "Node", node, "choice", [(n, n) for n in names]),
            Field("peer", "Peer (local node)", peers[0], "choice", [(n, n) for n in names]),
            Field("peer_id", "or peer node_id", hint="64 hex; leave empty to use the local node above"),
            Field("sats", "Capacity (sats)", "500000", "int"),
            self._wallet_field(label="Fund from wallet"),
            Field("close_to", "Closes pay", "=funding", "choice", dests),
            Field("fee_rate", "Fee rate (sat/vB)", "1", "float"),
        ], check, intro=["One transaction from the P2MR wallet straight into the channel's P2MR 2-of-2 output;",
                         "commitments are signed before the funding transaction is."])
        self._confirm("Open this channel?", pqln.preview_lines(op))
        return pqln.open_channel(wctx, op, progress=self.io.progress)

    def ln_close(self, ch):
        """ch: a channel row of the dashboard snapshot (node, channel_id, state, local, close_to)."""
        if ch.get("state") not in ("NORMAL", "AWAITING_FUNDING", "SPLICING"):
            raise pqln.PqlnError(f"channel is {ch.get('state')}: nothing to close")
        node = ch["node"]
        default = next((w.name for w in pqwallet.wallets(self.ctx)), "")
        current_is_wallet = bool(ch.get("close_to_wallet"))
        dests = self._dest_choices(node, ch.get("close_to"))

        def check(v):
            if v["how"] == "coop" and ch.get("state") != "NORMAL":
                raise ValueError(f"a cooperative close needs a NORMAL channel; this one is {ch['state']}")
            dest = v["dest"] or None
            label = pqln.resolve_dest(self.ctx, dest, node)[1] if dest else ch.get("close_to")
            return v["how"] == "force", dest, label
        force, dest, label = self._ask(f"Close channel {ch['channel_id'][:16]}… ({node} <-> {ch['peer']})", [
            Field("how", "How", "coop", "choice",
                  [("coop", "cooperative: one transaction, both sides paid at once"),
                   ("force", "force: broadcast our commitment, swept after the CSV delay")]),
            Field("dest", f"{node}'s share goes to", "" if current_is_wallet else default, "choice", dests),
        ], check, intro=[f"{node}'s balance: {ch.get('local', 0):,} sats of {ch.get('capacity', 0):,} "
                         f"(minus the closing fee)."])
        self._confirm("Close this channel?", [
            f"{'FORCE-close' if force else 'cooperatively close'} channel {ch['channel_id']}",
            f"{node} <-> {ch['peer']}, capacity {ch.get('capacity', 0):,} sats, state {ch.get('state')}",
            f"{node}'s share (about {ch.get('local', 0):,} sats minus fees) goes to {label}",
            "the peer's share goes where the peer chose",
        ] + (["a force close waits out the CSV delay before the sweep"] if force else []))
        return pqln.close_channel(self.ctx, node, ch["channel_id"], force=force, dest=dest,
                                  progress=self.io.progress)

    def ln_withdraw(self, node=None):
        names = self._running_nodes()
        node = node if node in names else names[0]

        def check(v):
            dest = v["to"]
            spk, label = pqln.resolve_dest(self.ctx, dest, v["node"])
            sats = self._int(v["sats"], "amount", common.DUST_LIMIT) if v["sats"] else None
            rate = int(self._rate(v["fee_rate"])) if v["fee_rate"] else None
            bal = pqln._call(v["node"], "pqaddress", timeout=120)
            if not bal["balance_sat"]:
                raise ValueError(f"node {v['node']}'s P2MR wallet has no confirmed coins")
            return v["node"], dest, label, sats, rate, bal
        node, dest, label, sats, rate, bal = self._ask("Move a node's wallet coins to a P2MR wallet", [
            Field("node", "Node", node, "choice", [(n, n) for n in names]),
            self._wallet_field(key="to", label="To wallet"),
            Field("sats", "Amount (sats, empty = all)", kind="int"),
            Field("fee_rate", "Fee rate (sat/vB, empty = node's)", kind="float"),
        ], check, intro=["The node keeps closed-channel sweeps and its own funds in its P2MR wallet;",
                         "this moves them into one of this repo's P2MR wallets."])
        self._confirm("Withdraw?", [f"node {node}'s P2MR wallet {bal['address']} holds {bal['balance_sat']:,} sats",
                                    f"move {'all of it' if sats is None else f'{sats:,} sats'} to {label}",
                                    f"signed by the node's SHRINCS key (counter {bal.get('shrincs_counter')})"])
        self.io.progress("signing and broadcasting from the node's wallet…")
        return pqln.withdraw(self.ctx, node, dest, sats, rate)
