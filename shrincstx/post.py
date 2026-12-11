"""`stx post`: ask for a message and put it on chain in an OP_RETURN output.

Two kinds of poster:
  attest vault   the message goes in a PQAT v2 text envelope, signed by the vault's SHRINCS (or hybrid)
                 key; anyone can check who wrote it with `stx attest verify TXID --expect-vault ADDR`.
                 The change returns to the same vault.
  P2MR wallet    the message is the OP_RETURN's raw UTF-8 bytes (explorers show it as plain text);
                 the change returns to the wallet.

Prompts and the preview go to stderr, so `--json` output on stdout stays clean.
"""
import sys

from . import envelope as env
from . import pqwallet
from .locks import attest, common
from .locks.common import Lock, LockError, Payment

DEFAULT_VAULT_SATS = 100_000
RAW_MAX = env.MAX_DEFAULT                    # plain-text OP_RETURN: the same 80 B every node relays
PQAT_MAX = env.MAX_DEFAULT - env.HEADER      # text that fits a standard PQAT envelope (73 B)


class Console:
    """Line-based prompts. Tests pass their own streams and `interactive`."""

    def __init__(self, inp=None, err=None, interactive=None):
        self.inp = inp or sys.stdin
        self.err = err or sys.stderr
        self.interactive = self.inp.isatty() if interactive is None else interactive
        if self.interactive and self.inp is sys.stdin:
            try:
                import readline  # noqa: F401  (line editing and history for input())
            except ImportError:
                pass

    def say(self, text=""):
        print(text, file=self.err)

    def ask(self, prompt, default=None):
        self.err.write(f"{prompt}{f' [{default}]' if default not in (None, '') else ''}: ")
        self.err.flush()
        if self.inp is sys.stdin:
            try:
                line = input()
            except EOFError:
                line = None
        else:
            line = self.inp.readline()
            line = line.rstrip("\n") if line else None
        if line is None:
            raise LockError("no answer (end of input)")
        line = line.strip()
        return line if line else ("" if default is None else str(default))

    def yes(self, prompt, default=False):
        while True:
            a = self.ask(f"{prompt} [{'Y/n' if default else 'y/N'}]").lower()
            if not a:
                return default
            if a in ("y", "yes"):
                return True
            if a in ("n", "no"):
                return False


class Poster:
    def __init__(self, kind, lock, coins):
        self.kind, self.lock, self.coins = kind, lock, coins

    @property
    def balance(self):
        return sum(u.sats for u in self.coins)

    @property
    def key_role(self):
        return "vault" if self.kind == "vault" else "main"

    @property
    def body_max(self):
        return PQAT_MAX if self.kind == "vault" else RAW_MAX

    def label(self):
        what = "attest vault" if self.kind == "vault" else "P2MR wallet, plain text"
        return f"{self.lock.name} ({what})"


def _vaults(ctx):
    return [Poster("vault", lk, pqwallet.utxos(ctx, lk))
            for lk in common.all_locks(ctx.cfg) if lk.type == attest.LOCK_TYPE]


def _wallet(ctx):
    w = common.wallet_lock(ctx)
    return Poster("wallet", w, pqwallet.utxos(ctx, w))


def _key_desc(ctx, poster):
    ks, key_id = ctx.keystore, poster.lock.key_id(poster.key_role)
    return f"{key_id} ({'hybrid' if ks.kind(key_id) == 'hybrid' else 'SHRINCS'})"


def choose_poster(ctx, con, vault=None, use_wallet=False):
    if use_wallet:
        return _wallet(ctx)
    if vault:
        lk = Lock.load(ctx.cfg, vault)
        if lk.type != attest.LOCK_TYPE:
            raise LockError(f"{lk.name} is a {lk.type} lock; --vault takes an attest vault (or use --wallet)")
        return Poster("vault", lk, pqwallet.utxos(ctx, lk))
    if not con.interactive:
        raise LockError("not a terminal: say who posts with --vault NAME or --wallet")

    vaults = _vaults(ctx)
    con.say("Post as:")
    for i, p in enumerate(vaults, 1):
        con.say(f"  {i}) {p.lock.name:14} {p.balance:>12,} sats  key {_key_desc(ctx, p)}  {p.lock.address}")
    con.say("  n) a new attest vault, funded from the P2MR wallet")
    con.say("  w) the P2MR wallet itself (plain-text OP_RETURN, no PQAT signature identity)")
    funded = [i for i, p in enumerate(vaults, 1) if p.balance > 0]
    default = str(funded[0]) if funded else "n"
    while True:
        a = con.ask("choose", default).lower()
        if a == "w":
            return _wallet(ctx)
        if a == "n":
            return new_vault(ctx, con)
        if a.isdigit() and 1 <= int(a) <= len(vaults):
            return vaults[int(a) - 1]
        con.say(f"  pick 1-{len(vaults)}, n or w" if vaults else "  pick n or w")


def new_vault(ctx, con):
    if ctx.dry_run:
        raise LockError("--dry-run cannot fund a new vault; make one first (stx attest new NAME, then stx fund)")
    n = 1
    while Lock.exists(ctx.cfg, f"id-{n}"):
        n += 1
    while True:
        name = con.ask("vault name", f"id-{n}")
        if not Lock.exists(ctx.cfg, name):
            break
        con.say(f"  a lock named {name} already exists")
    hybrid = con.yes("hybrid key (secp256k1 + P-521 + SHRINCS, about 200 B larger signatures)?", False)
    while True:
        a = con.ask("fund it with how many sats from the P2MR wallet", DEFAULT_VAULT_SATS)
        if a.isdigit() and int(a) >= 1000:
            sats = int(a)
            break
        con.say("  a whole number of sats, at least 1000")
    if not con.yes(f"create vault {name} and pay it {sats:,} sats from the P2MR wallet?", True):
        raise LockError("cancelled; nothing was created")
    made = attest.new(ctx, name, hybrid=hybrid)
    funded = pqwallet.fund(ctx, Lock.load(ctx.cfg, name), sats)
    con.say(f"  vault {name}: {made['address']}")
    con.say(f"  funding tx {funded['txid']} ({funded['links']['tx']})")
    lk = Lock.load(ctx.cfg, name)
    return Poster("vault", lk, pqwallet.utxos(ctx, lk))


def get_message(con, poster, message=None, allow_large=False):
    """The message text and whether it needs a large OP_RETURN."""
    large_max = env.MAX_LARGE - (env.HEADER if poster.kind == "vault" else 0)
    if message is None and not con.interactive:
        message = con.inp.read().strip("\r\n")  # piped in: the whole of stdin
    while True:
        if message is None:
            con.say(f"Message to post (one line; up to {poster.body_max} bytes for a standard OP_RETURN):")
            message = con.ask("message")
        size = len(message.encode("utf-8"))
        problem = None
        if not message:
            problem = "the message is empty"
        elif size > large_max:
            problem = f"{size} bytes is over the {large_max}-byte maximum"
        elif size > poster.body_max and not allow_large:
            if not con.interactive:
                problem = f"{size} bytes is over {poster.body_max}; pass --allow-large to post a large OP_RETURN"
            elif con.yes(f"that is {size} bytes, over the standard {poster.body_max}; post it as a large "
                         f"OP_RETURN (relayed by Core v30+ nodes only)?", False):
                allow_large = True
            else:
                problem = "shorten it"
        if problem is None:
            return message, size > poster.body_max
        if not con.interactive:
            raise LockError(problem)
        con.say(f"  {problem}")
        message = None


def op_return_data(poster, message, large):
    if poster.kind == "vault":
        return env.encode(env.KIND_TEXT, message.encode("utf-8"), allow_large=large)
    return message.encode("utf-8")


def estimate(ctx, poster, data, fee_rate):
    """(coin, counter, sig_size, fee, vsize) for a one-coin spend, or None when one coin cannot pay for it."""
    ks, key_id = ctx.keystore, poster.lock.key_id(poster.key_role)
    counter = None if ctx.stateless else ks.next_counter(key_id)
    sig_size = ks.expected_sig_size(key_id, ctx.stateless)
    if not poster.coins:
        return None
    coin = poster.coins[0]  # both spend paths take the largest coin first
    sizes = common.leaf_witness_sizes(poster.lock, "A", [sig_size])
    change = Payment(poster.lock.spk, None, "change")
    try:
        tx, fee, _ = common.plan_tx(coin, [], [common.op_return_output(data)], change, common.SEQUENCE_RBF,
                                    sizes, fee_rate=fee_rate)
    except LockError:
        return None
    return coin, counter, sig_size, fee, common.vsize_with_witness(tx, [sizes])


def preview(ctx, con, poster, message, data, fee_rate):
    con.say("")
    con.say("About to post:")
    con.say(f"  from       {poster.label()}  {poster.lock.address}")
    con.say(f"  message    {message!r} ({len(message.encode('utf-8'))} B)")
    fmt = "PQAT v2 text envelope" if poster.kind == "vault" else "raw UTF-8"
    con.say(f"  OP_RETURN  {len(data)} B, {fmt}{', large' if len(data) > env.MAX_DEFAULT else ''}")
    est = estimate(ctx, poster, data, fee_rate)
    key = _key_desc(ctx, poster)
    if est is None:
        if poster.kind == "vault":
            raise LockError(f"{poster.lock.name} has {poster.balance} sats, not enough for the fee: "
                            f"stx fund {poster.lock.name} --sats {DEFAULT_VAULT_SATS}")
        con.say(f"  signer     {key}; the wallet combines coins, fee is set when signing")
    else:
        coin, counter, sig_size, fee, vsize = est
        mode = f"stateful counter {counter}" if counter is not None else "stateless"
        con.say(f"  spends     {coin.outpoint} ({coin.sats:,} sats, {coin.confirmations} conf)")
        con.say(f"  signer     {key}, {mode}, {sig_size} B signature")
        con.say(f"  fee        {fee:,} sats ({vsize} vB at {fee_rate:g} sat/vB); change returns to {poster.lock.name}")
    if ctx.dry_run:
        con.say("  mode       dry run: signed and checked with testmempoolaccept, not broadcast "
                "(the signing counter is still used)")
    return est


def run(ctx, *, vault=None, use_wallet=False, message=None, allow_large=False, fee_rate=1.0, yes=False, con=None):
    con = con or Console()
    if not con.interactive and not yes:
        raise LockError("not a terminal: pass --yes to sign without the confirmation prompt")
    try:
        poster = choose_poster(ctx, con, vault, use_wallet)
        message, large = get_message(con, poster, message, allow_large)
        data = op_return_data(poster, message, large)
        est = preview(ctx, con, poster, message, data, fee_rate)
        verb = "sign and check (dry run)" if ctx.dry_run else "sign and broadcast"
        if not yes and not con.yes(f"{verb}?", False):
            return {"title": "cancelled; nothing was signed"}
    except KeyboardInterrupt:
        con.say("")
        return {"title": "cancelled; nothing was signed"}

    if poster.kind == "vault":
        res = attest.attest(ctx, poster.lock.name, text=message, allow_large=large, fee_rate=fee_rate,
                            outpoint=est[0].outpoint if est else None)
    else:
        res = pqwallet.pay(ctx, [], trailing=[common.op_return_output(data)], fee_rate=fee_rate,
                           title="message posted from the P2MR wallet",
                           extra={"payload": f"plain text, {len(data)} B"},
                           warnings=(["over 80 B: only nodes relaying large OP_RETURNs will take it"]
                                     if large else []))
    res["title"] = f"{'checked (dry run)' if ctx.dry_run else 'posted'}: {message!r}"
    res = {"title": res.pop("title"), "message": message, "posted_by": f"{poster.label()} {poster.lock.address}",
           **res}
    return res


def register(sub):
    p = sub.add_parser("post", help="prompt for a message and post it on chain in an OP_RETURN")
    who = p.add_mutually_exclusive_group()
    who.add_argument("--vault", metavar="NAME", help="sign with this attest vault (PQAT text envelope)")
    who.add_argument("--wallet", action="store_true", help="post plain text from the P2MR wallet")
    p.add_argument("-m", "--message", help="skip the prompt (piped stdin is read as the message too)")
    p.add_argument("--allow-large", action="store_true", help="allow a message over the standard 80 B OP_RETURN")
    p.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    p.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    p.set_defaults(func=lambda ctx, a: run(ctx, vault=a.vault, use_wallet=a.wallet, message=a.message,
                                           allow_large=a.allow_large, fee_rate=a.fee_rate, yes=a.yes))
