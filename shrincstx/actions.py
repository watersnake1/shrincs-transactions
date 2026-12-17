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
(or the node's own P2MR wallet); a payment to a non-P2MR address is flagged before it is signed.
Password locks and multisig locks are P2MR outputs too; spending one goes to a P2MR wallet unless an
address is typed."""
import glob
import hashlib
import json
import os
from dataclasses import dataclass, field

from . import pqln, pqwallet, psbt
from .keystore import CounterMoved, KeystoreError
from .locks import common, multisig, pwlock
from .locks.common import LockError, Payment
from .node import NodeError

ERRORS = (LockError, NodeError, KeystoreError, pqln.PqlnError, ValueError, RuntimeError, OSError)


@dataclass
class Field:
    key: str
    label: str
    default: str = ""
    kind: str = "text"               # text | int | float | choice | secret (typed, shown masked)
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
        secret = {f.key for f in fields if f.kind == "secret"}  # a password keeps its spaces
        while True:
            got = self.io.form(title, fields, values=values, error=error, intro=list(intro))
            if got is None:
                raise Cancelled()
            values = got
            try:
                return check({k: (v.strip() if isinstance(v, str) and k not in secret else v)
                              for k, v in got.items()})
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

    # ---------------------------------------------------------------- locks: shared pieces
    _PLACEHOLDER_P2MR = b"\x52\x20" + b"\x00" * 32  # same size as any lock's output, for checking funds

    def _lock_name(self, name):
        if not pqwallet.NAME_RE.match(name):
            raise ValueError("name: a letter, then up to 31 letters, digits, '-' or '_'")
        if common.Lock.exists(self.ctx.cfg, name):
            raise ValueError(f"a wallet or lock named {name} exists already")
        return name

    def _recovery(self, text):
        rb = self._int(text, "recovery delay", 1)
        if rb > common.MAX_CSV_BLOCKS:
            raise ValueError(f"recovery delay: at most {common.MAX_CSV_BLOCKS:,} blocks (BIP 68)")
        return rb

    def _fund_fields(self, wallet, optional=True):
        wf = self._wallet_field(wallet, label="Fund from wallet")
        if optional:
            wf.choices = wf.choices + [("", "do not fund now")]
        return [wf, Field("sats", "Amount (sats)", "100000", "int"), Field("fee_rate", "Fee rate (sat/vB)", "1", "float")]

    def _check_funding(self, v):
        """(wallet ctx, sats, fee rate), or None for 'do not fund now'. Fails here (in the form) if the
        wallet cannot pay, before any key or lock file is made."""
        if not v["wallet"]:
            return None
        wctx = self._wctx(v["wallet"])
        sats, rate = self._int(v["sats"], "amount", common.DUST_LIMIT), self._rate(v["fee_rate"])
        pqwallet.plan_pay(wctx, [Payment(self._PLACEHOLDER_P2MR, sats)], fee_rate=rate)
        return wctx, sats, rate

    def _fund(self, lock, funding):
        """Pay into a lock from a P2MR wallet after showing the exact transaction. None if declined."""
        wctx, sats, rate = funding
        payment = Payment(lock.spk, sats, f"{lock.address} ({lock.name})")
        for _attempt in range(3):
            plan = pqwallet.plan_pay(wctx, [payment], fee_rate=rate)
            wname = plan["lock"].name
            if not self.io.confirm(f"Fund {lock.name}?", self._plan_lines(wctx, plan, [
                    f"pay {sats:,} sats into {lock.type} lock {lock.name}",
                    f"from P2MR wallet ({wname}); change returns to it"])):
                return None
            self.io.progress("signing with SHRINCS and checking with the node…")
            try:
                res = pqwallet.sign_plan(wctx, plan, title=f"funded {lock.name} from P2MR wallet ({wname})")
            except CounterMoved:
                continue
            vout = next(i for i, o in enumerate(plan["tx"].vout) if bytes(o.scriptPubKey) == bytes(lock.spk))
            if not self.ctx.dry_run:
                lock.record_funding(res["txid"], vout, sats, f"P2MR wallet ({wname})")
            res["funding"] = f"{res['txid']}:{vout} ({sats:,} sats)"
            return res
        raise LockError("the wallet key kept being used by another process; try again")

    def _created(self, res, lock, funding):
        """A creation result, funded now if the form asked for it."""
        res["next"] = ["Locks view (3): Enter on the lock to fund or spend it"] + list(res.get("next", []))
        if funding is None:
            return res
        f = self._fund(lock, funding)
        if f is None:
            res["title"] += " (not funded)"
            res.setdefault("warnings", []).append("funding declined: the lock holds nothing yet; Locks view: f funds it")
            return res
        res["title"] += f", funded with {funding[1]:,} sats"
        res["funding"] = {k: f[k] for k in ("funding", "txid", "fee", "outputs", "signatures", "broadcast", "links")
                          if k in f}
        return res

    def fund_lock(self, name, wallet=None):
        lock = common.Lock.load(self.ctx.cfg, name)
        funding = self._ask(f"Fund {lock.type} lock {lock.name}", self._fund_fields(wallet, optional=False),
                            self._check_funding, intro=[f"address {lock.address}"])
        res = self._fund(lock, funding)
        if res is None:
            raise Cancelled()
        return res

    def _dest_fields(self, wallet=None):
        names = [w.name for w in pqwallet.wallets(self.ctx)]
        choices = [(n, f"P2MR wallet ({n})") for n in names] + [("=addr", "the address below")]
        default = wallet if wallet in names else (names[0] if names else "=addr")
        return [Field("dest", "Send to", default, "choice", choices),
                Field("to", "Address", hint="only with 'the address below'; tb1z… stays quantum-safe"),
                Field("sats", "Amount to it (sats, empty = all)", kind="int",
                      hint="only with an address; the rest returns to the default P2MR wallet"),
                Field("fee_rate", "Fee rate (sat/vB)", "1", "float")]

    def _dest_check(self, v):
        """(ctx whose P2MR wallet takes the remainder, --to list, description, fee rate)."""
        rate = self._rate(v["fee_rate"])
        if v["dest"] != "=addr":
            if v["to"] or v["sats"]:
                raise ValueError("address and amount go with 'the address below'; a wallet takes everything")
            wctx = self._wctx(v["dest"])
            return wctx, [], f"everything (minus the fee) to P2MR wallet ({v['dest']}) {common.wallet_lock(wctx).address}", rate
        if not v["to"]:
            raise ValueError("enter the address, or choose a wallet")
        spk = self.ctx.node.address_spk(v["to"])
        if v["sats"]:
            sats = self._int(v["sats"], "amount", common.DUST_LIMIT)
            to, label = [f"{v['to']}:{sats}"], (f"{sats:,} sats to {v['to']}, the rest to P2MR wallet "
                                                f"({self.ctx.cfg.p2mr_wallet})")
        else:
            to, label = [v["to"]], f"everything (minus the fee) to {v['to']}"
        if not common.is_p2mr_spk(spk):
            label += "  !! NOT quantum-safe (not P2MR)"
        return self.ctx, to, label, rate

    @staticmethod
    def _coin_line(utxo):
        return f"coin {utxo.outpoint} ({utxo.sats:,} sats, {utxo.confirmations} confirmation(s))"

    # ---------------------------------------------------------------- password locks
    def new_pwlock(self, wallet=None):
        def check(v):
            name, pw = self._lock_name(v["name"]), None
            if v["secret"] == "typed":
                pw = v["password"].encode()
                if not pw:
                    raise ValueError("type a password, or choose 32 random bytes")
                if v["password"] != v["again"]:
                    raise ValueError("the two passwords differ")
                pwlock.check_password(pw)
            elif v["password"] or v["again"]:
                raise ValueError("a password is typed only with 'one I type'; clear it or change the choice")
            return name, v["variant"], pw, self._recovery(v["recovery"]), self._check_funding(v)
        name, variant, pw, rb, funding = self._ask("New password-locked output", [
            Field("name", "Name", hint="e.g. bounty1"),
            Field("variant", "Spending needs", "sig", "choice",
                  [("sig", "the password AND the owner's SHRINCS signature"),
                   ("bare", "the password alone (a public bounty: front-runnable)")]),
            Field("secret", "Password", "random", "choice",
                  [("random", "32 random bytes, kept in the keystore"), ("typed", "one I type below")]),
            Field("password", "Password (typed)", kind="secret", hint="kept nowhere: remember it"),
            Field("again", "Password again", kind="secret"),
            Field("recovery", "Owner takes it back after", str(common.DEFAULT_RECOVERY_BLOCKS), "int",
                  hint="blocks (leaf B, CSV): about 150 s each"),
            *self._fund_fields(wallet),
        ], check, intro=["A P2MR output whose leaf A opens with a password (SHA-256 preimage); leaf B lets the",
                         "owner (a new SHRINCS key) take an unclaimed coin back after the delay."])
        lines = [f"lock {name}: P2MR, two leaves",
                 "  A: OP_SHA256 <SHA256(pw)> OP_EQUAL" + ("VERIFY <owner> OP_CHECKSIG" if variant == "sig" else ""),
                 f"  B: {rb} OP_CSV OP_DROP <owner> OP_CHECKSIG",
                 f"owner key: new SHRINCS key {name}-owner",
                 ("password: 32 random bytes, stored in the keystore (back it up)" if pw is None else
                  f"password: {len(pw)} bytes typed, stored nowhere")]
        if pw is not None and len(pw) < pwlock.MIN_SAFE_PASSWORD:
            lines.append(f"!! a {len(pw)}-byte password can be guessed offline against the address, forever")
        if variant == "bare":
            lines.append("!! " + pwlock.FRONT_RUN_WARNING)
        lines.append(f"then: fund it with {funding[1]:,} sats from P2MR wallet ({funding[0].cfg.p2mr_wallet}); "
                     "you see the transaction before it is signed" if funding else "then: no funding now")
        self._confirm("Create this password lock?", lines)
        self.io.progress("generating the owner's SHRINCS key…")
        res = pwlock.new(self.ctx, name, variant, pw, random=pw is None, recovery_blocks=rb)
        return self._created(res, common.Lock.load(self.ctx.cfg, name), funding)

    def pwlock_spend(self, name, wallet=None):
        lock = pwlock._load(self.ctx, name)
        p = lock.data["params"]
        stored = bool(p.get("password_secret"))
        utxo = common.find_utxo(self.ctx, lock)
        fields = ([Field("source", "Password", "stored", "choice",
                         [("stored", "the random secret in the keystore"), ("typed", "type it below")])]
                  if stored else [])
        fields += [Field("password", "Password" + (" (typed)" if stored else ""), kind="secret")] + \
            self._dest_fields(wallet)

        def check(v):
            use_stored = stored and v.get("source") == "stored"
            pw = None
            if use_stored:
                pwlock.stored_password(self.ctx, lock)
            else:
                pw = v["password"].encode()
                if not pw:
                    raise ValueError("type the password")
                if hashlib.sha256(pw).hexdigest() != p["password_sha256"]:
                    raise ValueError("wrong password: its SHA-256 is not the lock's")
            return (use_stored, pw) + self._dest_check(v)
        use_stored, pw, sctx, to, label, rate = self._ask(f"Spend password lock {lock.name}", fields, check, intro=[
            self._coin_line(utxo), f"leaf A: {lock.data['leaves']['A']['role']}"])
        warn = ["!! the password becomes public in this transaction's witness: never reuse it"]
        if p["variant"] == "bare":
            warn.append("!! " + pwlock.FRONT_RUN_WARNING)
        self._confirm("Spend with the password?", [
            f"spend {self._coin_line(utxo)} of password lock {lock.name} through leaf A",
            f"send {label}", f"fee rate {rate} sat/vB"]
            + ([f"signed by owner key {lock.key_id('owner')} (one SHRINCS counter)"] if p["variant"] == "sig" else [])
            + warn)
        self.io.progress("checking with the node and broadcasting…")
        return pwlock.spend(sctx, lock.name, pw, use_stored=use_stored, to=to, fee_rate=rate)

    def pwlock_recover(self, name, wallet=None):
        lock = pwlock._load(self.ctx, name)
        rb = lock.data["recovery_blocks"]
        utxo = common.find_utxo(self.ctx, lock, min_confirmations=rb)
        common.recovery_check(lock, utxo)
        sctx, to, label, rate = self._ask(f"Owner recovery of {lock.name} (leaf B)", self._dest_fields(wallet),
                                          self._dest_check, intro=[self._coin_line(utxo),
                                                                   f"leaf B: {lock.data['leaves']['B']['role']}"])
        self._confirm("Take the coin back?", [f"spend {self._coin_line(utxo)} through leaf B (no password)",
                                              f"send {label}", f"signed by owner key {lock.key_id('owner')}"])
        self.io.progress("signing with SHRINCS and broadcasting…")
        return pwlock.recover(sctx, lock.name, to=to, fee_rate=rate)

    # ---------------------------------------------------------------- multisig locks
    def new_multisig(self, wallet=None):
        ks = self.ctx.keystore

        def check(v):
            name = self._lock_name(v["name"])
            local = self._int(v["local"] or "0", "new co-signer keys", 0)
            ext = [a for a in v["external"].replace(",", " ").split() if a]
            parsed = [multisig.parse_pubkey(a)[1] for a in ext]
            if len(set(parsed)) != len(parsed):
                raise ValueError("a co-signer key is given twice")
            n = local + len(ext)
            if not 1 <= n <= multisig.MAX_KEYS:
                raise ValueError(f"1 to {multisig.MAX_KEYS} co-signers in all; {n} given")
            k = self._int(v["threshold"], "threshold", 1)
            if k > n:
                raise ValueError(f"threshold: at most the {n} co-signer(s)")
            ids = [f"{name}-cosigner{i + 1}" for i in range(local)]
            taken = [i for i in ids + [f"{name}-holder"] if ks.has(i)]
            if taken:
                raise ValueError(f"the keystore already holds {', '.join(taken)}")
            return name, k, ids, ext, v["kind"] == "hybrid", self._recovery(v["recovery"]), self._check_funding(v)
        name, k, ids, ext, hybrid, rb, funding = self._ask("New multisig output", [
            Field("name", "Name", hint="e.g. treasury"),
            Field("threshold", "Co-signatures needed (k)", "2", "int"),
            Field("local", "New co-signer keys made here", "3", "int",
                  hint="a number; these keys live in this keystore, next to the holder key (good for testing)"),
            Field("external", "Other co-signers' keys", hint="pubkey hex or KEY.pub.json paths, spaces or commas "
                                                             "between (from: stx multisig keygen)"),
            Field("kind", "Key type (new keys)", "shrincs", "choice",
                  [("shrincs", "SHRINCS (type 0x01, hash-based only)"),
                   ("hybrid", "hybrid (type 0x07: SHRINCS + P-521 + secp256k1)")]),
            Field("recovery", "Co-signers alone after", str(common.DEFAULT_RECOVERY_BLOCKS), "int",
                  hint="blocks (leaf B, CSV): about 150 s each"),
            *self._fund_fields(wallet),
        ], check, intro=["A P2MR output: leaf A needs the holder (a new key here) AND k of n co-signers;",
                         "leaf B lets k co-signers spend without the holder after the delay. Every key is SHRINCS."])
        n = len(ids) + len(ext)
        lines = [f"lock {name}: holder + {k} of {n} co-signers; recovery: {k} of {n} after {rb} blocks",
                 "  A: <holder> CHECKSIGVERIFY <c1> CHECKSIG <c2> CHECKSIGADD … <k> NUMEQUAL",
                 f"  B: {rb} CSV DROP <c1> CHECKSIG … <k> NUMEQUAL",
                 f"holder key: new {'hybrid' if hybrid else 'SHRINCS'} key {name}-holder"]
        lines += [f"co-signer {i + 1}: new key {kid} (this keystore)" for i, kid in enumerate(ids)]
        lines += [f"co-signer {len(ids) + i + 1}: {a if len(a) < 48 else a[:44] + '…'}" for i, a in enumerate(ext)]
        if ids:
            lines.append("note: co-signer keys made here sit beside the holder key; a co-signer elsewhere "
                         "runs stx multisig keygen and gives you its .pub.json")
        lines.append(f"then: fund it with {funding[1]:,} sats from P2MR wallet ({funding[0].cfg.p2mr_wallet}); "
                     "you see the transaction before it is signed" if funding else "then: no funding now")
        self._confirm("Create this multisig lock?", lines)
        pubs = []
        for kid in ids:
            self.io.progress(f"generating co-signer key {kid}…")
            pubs.append(multisig.keygen(self.ctx, kid, hybrid=hybrid)["public_file"])
        self.io.progress("generating the holder key…")
        res = multisig.new(self.ctx, name, pubs + ext, k, recovery_blocks=rb, holder_hybrid=hybrid)
        return self._created(res, common.Lock.load(self.ctx.cfg, name), funding)

    def _local_cosigners(self, lock):
        """[(index, key_id)] of the lock's co-signers whose key is in this keystore."""
        ks, out = self.ctx.keystore, []
        for i, pk in enumerate(lock.data["params"]["cosigners"]):
            rec = lock.data["keys"].get(f"cosigner{i + 1}") or {}
            kid = rec.get("id")
            if kid and ks.has(kid) and ks.pubkey(kid).hex() == pk:
                out.append((i, kid))
        return out

    @staticmethod
    def request_signatures(lock, req):
        """{co-signer index: signature file} of files beside the lock that sign this request's txid."""
        cos, got = req.get("cosigners", []), {}
        for path in sorted(glob.glob(os.path.join(os.path.dirname(lock.path), f"{glob.escape(lock.name)}.*.sig.json"))):
            try:
                with open(path) as f:
                    s = json.load(f)
            except (OSError, ValueError):
                continue
            if s.get("txid") == req.get("txid") and s.get("pubkey") in cos:
                got.setdefault(cos.index(s["pubkey"]), path)
        return got

    @staticmethod
    def _request_lines(req):
        lines = [f"request {req['txid']} (leaf {req['leaf']}: {req['leaf_role']})",
                 "spends " + ", ".join(f"{s['txid']}:{s['vout']} ({s['amount']:,} sats)" for s in req["spent_outputs"])]
        lines += [f"  #{i} {o['sats']:,} sats -> {o['to']}" for i, o in enumerate(req["outputs"])]
        lines.append(f"fee {req['fee']:,} sats (sized for the largest signatures)")
        return lines

    def multisig_spend(self, name, wallet=None):
        lock = multisig._load_multisig(self.ctx, name)
        k, n = lock.data["params"]["threshold"], len(lock.data["params"]["cosigners"])
        utxo = common.find_utxo(self.ctx, lock)

        def check(v):
            if v["leaf"] == "B":
                rb = lock.data["recovery_blocks"]
                deep = common.find_utxo(self.ctx, lock, min_confirmations=rb)
                common.recovery_check(lock, deep)
            return (v["leaf"],) + self._dest_check(v)
        leaf, sctx, to, label, rate = self._ask(f"Spend multisig lock {lock.name}", [
            Field("leaf", "Path", "A", "choice",
                  [("A", f"A: holder + {k} of {n} co-signers"),
                   ("B", f"B: recovery, {k} of {n} co-signers alone (after {lock.data['recovery_blocks']} blocks)")]),
            *self._dest_fields(wallet)], check, intro=[self._coin_line(utxo)])
        self.io.progress("writing the signing request…")
        prep = multisig.prepare(sctx, lock.name, to=to, fee_rate=rate, recovery=leaf == "B")
        return self._multisig_continue(lock, prep["request"], [f"send {label}"])

    def multisig_continue(self, name):
        """Pick up the lock's pending request: co-sign with local keys, then finalize."""
        lock = multisig._load_multisig(self.ctx, name)
        path = multisig._request_path(lock)
        if not os.path.exists(path):
            raise LockError(f"{lock.name} has no signing request; choose Spend first")
        return self._multisig_continue(lock, path, [])

    def _multisig_continue(self, lock, req_path, head):
        with open(req_path) as f:
            req = json.load(f)
        k = req["threshold"]
        head = head + self._request_lines(req)
        have = self.request_signatures(lock, req)
        local = [(i, kid) for i, kid in self._local_cosigners(lock) if i not in have]
        signed = []
        if len(have) < k and local:
            use = local[: k - len(have)]
            if self.io.confirm("Co-sign with keys in this keystore?", head + [
                    "", f"{len(have)} of {k} co-signer signature(s) so far",
                    "sign with " + ", ".join(kid for _, kid in use),
                    f"uses {len(use)} SHRINCS counter(s), even if the spend is never broadcast"]):
                for i, kid in use:
                    self.io.progress(f"checking the request and co-signing with {kid}…")
                    have[i] = multisig.cosign(self.ctx, req_path, kid, yes=True)["signature_file"]
                    signed.append(kid)
        status = {"request": req_path, "txid": req["txid"], "signed_now": signed,
                  "signatures": f"{len(have)} of {k} co-signer(s)"}
        if len(have) < k:
            return {"title": f"multisig {lock.name}: {len(have)} of {k} co-signature(s), waiting", **status,
                    "next": [f"each other co-signer: stx multisig cosign {req_path} --key KEY_ID",
                             f"put their .sig.json files in {os.path.dirname(lock.path)}, then Locks view: "
                             "Enter on the lock, Continue the signing request"]}
        holder = []
        if req["leaf"] == "A":
            hid = lock.key_id("holder")
            holder = [f"then the holder signs ({hid}, one SHRINCS counter)" if self.ctx.keystore.has(hid) else
                      f"!! the holder key {hid} is not in this keystore: finalize will refuse"]
        if not self.io.confirm("Finalize and broadcast?", head + ["", f"{len(have)} co-signer signature(s): "
                               + ", ".join(f"#{i + 1}" for i in sorted(have))] + holder):
            return {"title": f"multisig {lock.name}: ready to finalize (not broadcast)", **status,
                    "next": ["Locks view: Enter on the lock, Continue the signing request"]}
        self.io.progress("checking signatures, signing as holder, broadcasting…")
        res = multisig.finalize(self.ctx, lock.name, list(have.values()), req_path)
        if signed:
            res["signed_now"] = signed
        return res
