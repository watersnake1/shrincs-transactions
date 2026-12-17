"""First-run setup: create a wallet, or restore one from its 24 words or from a backup file.

The flow (`setup`) talks to the user only through an io object (form, confirm, show, choose, progress),
like the dashboard's actions, so tests drive it without a terminal; `run` shows it with curses.

    1 welcome                 test coins only; where files go
    2 create | restore words | restore backup
    3 the 24 words (shown, then 3 of them asked back) | the words typed in | the backup file
    4 password, twice
    5 wallet: key kind, recovery leaf delay
    6 Lightning: on/off, proposal
    7 create the keystore, start the node; restore: wait for sync, then scan
"""
import os
import random
import threading
import time

from . import backup, config, managed_node, pqwallet, restore as restore_mod, seed
from .actions import Cancelled, Field, MIN_PASSWORD, _password_rules
from .keystore import KIND_HYBRID, KIND_SHRINCS, Keystore, KeystoreError
from .locks import common
from .locks.common import Ctx, LockError

PROPOSALS = [("dual-leaf", "Dual-Leaf P2MR (SHRINCS, leaf 0xc2)"), ("hashcover", "HashCover (OP_CHECKSHRINCS, 0xc0)")]


def _ask(io, title, fields, check, intro=()):
    values, error = {f.key: f.default for f in fields}, None
    secret = {f.key for f in fields if f.kind == "secret"}
    while True:
        got = io.form(title, fields, values=values, error=error, intro=list(intro))
        if got is None:
            raise Cancelled()
        values = got
        try:
            return check({k: (v.strip() if isinstance(v, str) and k not in secret else v) for k, v in got.items()})
        except (ValueError, LockError, KeystoreError) as e:
            error = str(e)


def _words_lines(words):
    w = words.split()
    return [f"  {i + 1:2}. {w[i]:<10}  {i + 9:2}. {w[i + 8]:<10}  {i + 17:2}. {w[i + 16]}" for i in range(8)]


def _new_words(io, rng=random):
    words = seed.new_mnemonic()
    io.show("Your recovery phrase", [
        "Write these 24 words on paper, in order, and keep them somewhere safe.",
        "They restore the default wallet on any computer. Anyone who has them can take its coins.",
        "", *_words_lines(words), "",
        "Next you will type three of them back."])
    w = words.split()
    picks = sorted(rng.sample(range(24), 3))

    def check(v):
        for i in picks:
            if v[f"w{i}"].lower() != w[i]:
                raise ValueError(f"word {i + 1} is not right; look at your paper again (Esc goes back)")
        return True
    while True:
        try:
            _ask(io, "Check your recovery phrase", [Field(f"w{i}", f"Word {i + 1}") for i in picks], check)
            return words
        except Cancelled:
            io.show("Your recovery phrase", _words_lines(words))


def _typed_words(io):
    def check(v):
        words = seed.check(v["words"])
        if len(words.split()) != 24:
            raise ValueError("this wallet uses 24-word phrases")
        return words, v["passphrase"]
    return _ask(io, "Restore from your recovery phrase", [
        Field("words", "24 words", hint="separated by spaces; the first 4 letters of each word are enough "
                                        "to recognise it, but type whole words"),
        Field("passphrase", "Passphrase (optional)", kind="secret", hint="only if you set a 25th word")],
        check, intro=["Coins of the default wallet come back. Locks and Lightning channels need a backup file."])


def _password(io):
    def check(v):
        _password_rules(v["password"], v["again"])
        return v["password"]
    return _ask(io, "Choose a password", [
        Field("password", "Password", kind="secret", hint=f"{MIN_PASSWORD} characters or more; a long phrase is best"),
        Field("again", "Again", kind="secret")], check, intro=[
        "The password encrypts your keys on this computer (scrypt + AES-256-GCM).",
        "It is asked when the app starts and before signing after a while idle.",
        "If you forget it, the recovery phrase restores the default wallet; locks and Lightning",
        "channels come back only from a backup file (m menu > Export backup)."])


def _wallet_options(io, restoring=False):
    def check(v):
        return v["kind"], common.parse_delay(v["delay"]), v["lightning"] == "yes", v["proposal"]
    intro = ["Leaf A spends with the wallet key; leaf B lets the backup key (also from your words) move",
             "the coins after a delay, if the wallet key is ever lost or its signatures run out."]
    if restoring:
        intro += ["", "Restoring: give the delay and key kind the wallet had (both are tried with the defaults)."]
    return _ask(io, "Wallet options", [
        Field("kind", "Key kind", KIND_SHRINCS, "choice",
              [(KIND_SHRINCS, "SHRINCS (post-quantum, 49-byte key)"),
               (KIND_HYBRID, "hybrid 0x07 (SHRINCS + P-521 + secp256k1)")]),
        Field("delay", "Recovery leaf delay", str(common.DEFAULT_RECOVERY_BLOCKS),
              hint="blocks (576), or 12h, 4d, 2w; at most 65535 blocks (about 113 days)"),
        Field("lightning", "Lightning node", "yes", "choice", [("yes", "run one"), ("no", "not now")]),
        Field("proposal", "Lightning scripts", "dual-leaf", "choice", PROPOSALS)], check, intro=intro)


def _wait_for_sync(io, cfg, poll=5):
    while True:
        i = managed_node.info(cfg)
        if i and i["synced"]:
            return i
        io.progress(f"{managed_node.progress_line(i)} — the restore scan runs once the node has caught up")
        time.sleep(poll)


def finish_restore(cfg, ctx, io):
    """The scan of a restore from words (also run by app.ui when the wizard was quit while syncing)."""
    kind = cfg.setting("SHRINCSNET_KEY_KIND", KIND_SHRINCS)
    delay = int(cfg.setting("SHRINCSNET_RECOVERY_BLOCKS", common.DEFAULT_RECOVERY_BLOCKS))
    if cfg.managed_node:
        _wait_for_sync(io, cfg)
    io.progress("scanning the chain for your wallet's coins…")
    res = restore_mod.restore(ctx, kinds=(KIND_SHRINCS, KIND_HYBRID),
                              recovery_blocks=sorted({delay, common.DEFAULT_RECOVERY_BLOCKS}),
                              new_kind=kind, new_recovery_blocks=delay, progress=io.progress)
    config.save_setting("SHRINCSNET_RESTORE_PENDING", "0")
    return res


def setup(cfg, io, *, rng=random, scrypt_n=None, node=None, esplora=None):
    """The whole first-run flow. Returns a result dict, or None if the user quit."""
    kw = {"scrypt_n": scrypt_n} if scrypt_n else {}
    try:
        if not io.confirm("Welcome to shrincs-wallet", [
                "A wallet for SHRINCSnet, the post-quantum Bitcoin signet: coins live in P2MR outputs",
                "signed with SHRINCS hash-based signatures.",
                "",
                "Test coins only. The consensus code has not been reviewed.",
                "",
                f"Your files: {cfg.home}",
                "",
                "Continue?"]):
            return None
        how = io.choose("Set up", [("Create a new wallet", "create"),
                                   ("Restore from a 24-word recovery phrase", "words"),
                                   ("Restore from a backup file", "backup")])
        if how is None:
            return None
        if how == "backup":
            return _from_backup(cfg, io)
        words, passphrase = (_new_words(io, rng), "") if how == "create" else _typed_words(io)
        pw = _password(io)
        kind, delay, lightning, proposal = _wallet_options(io, restoring=how == "words")
    except Cancelled:
        return None

    io.progress("encrypting the keystore (scrypt: a second or two)…")
    ks = Keystore.create(cfg.keystore, pw, mnemonic=words, passphrase=passphrase, **kw)
    for k, v in (("SHRINCSNET_LIGHTNING", "1" if lightning else "0"), ("SHRINCSNET_LN_PROPOSAL", proposal),
                 ("SHRINCSNET_KEY_KIND", kind), ("SHRINCSNET_RECOVERY_BLOCKS", str(delay)),
                 ("SHRINCSNET_RESTORE_PENDING", "1" if how == "words" else "0")):
        config.save_setting(k, v)
    ctx = Ctx(cfg, keystore=ks, node=node, esplora=esplora)
    if cfg.managed_node:
        io.progress("starting the SHRINCSnet node…")
        managed_node.start(cfg)
    if how == "create":
        lock, _ = pqwallet.init(ctx, hybrid=kind == KIND_HYBRID, recovery_blocks=delay)
        return {"title": "your wallet is ready", "address": lock.address,
                "recovery_leaf": f"backup key after {common.describe_delay(delay)}",
                "next": ["get test coins: m menu > Claim test coins from the faucet",
                         "the node keeps syncing in the background; balances appear once it has caught up"]}
    return finish_restore(cfg, ctx, io)


def _from_backup(cfg, io):
    def check(v):
        path = os.path.abspath(os.path.expanduser(v["path"]))
        if not os.path.exists(path):
            raise ValueError(f"no file {path}")
        backup.read(path, v["password"])  # raises on a wrong password
        return path, v["password"]
    path, pw = _ask(io, "Restore from a backup file", [
        Field("path", "Backup file"), Field("password", "Its password", kind="secret")], check, intro=[
        "Every key in a backup signs statelessly afterwards (its counters may be out of date):",
        "move your coins to fresh keys soon (wallet rotate; spend the locks)."])
    io.progress("restoring…")
    n = backup.restore(path, pw, cfg.home, cfg.keystore)
    Keystore(cfg.keystore).unlock(pw)
    if cfg.managed_node:
        managed_node.start(cfg)
    return {"title": "backup restored", "keys": f"{n} (all sign statelessly now)",
            "password": "the same as when the backup was made",
            "next": ["Wallets view: rotate the wallet to a fresh key (m menu)"]}


def run(cfg):
    """Run the wizard full screen; True when a wallet is ready."""
    from .dashboard import ModalUI
    import curses

    class Screen(ModalUI):
        def __init__(self):
            self.modal, self.task_text, self.result, self.error, self.finished = None, "", None, None, False

        def flow(self):
            try:
                self.result = setup(cfg, self)
                if self.result:
                    from . import report
                    self.show(self.result.get("title", "done"), report.lines(self.result))
            except Exception as e:  # noqa: BLE001
                self.error = f"{type(e).__name__}: {e}"
                self.show("Setup failed", [self.error, "", "Nothing is lost: run shrincs-wallet again."])
            finally:
                self.finished = True

        def main(self, scr):
            curses.curs_set(0)
            self._colors()
            scr.timeout(250)
            scr.keypad(True)
            threading.Thread(target=self.flow, daemon=True).start()
            while not self.finished:
                scr.erase()
                h, w = scr.getmaxyx()
                self._put(scr, 0, 0, " shrincs-wallet setup ".ljust(w), curses.A_REVERSE)
                m = self.modal
                if m is not None:
                    self._draw_modal(scr, m, h, w)
                elif self.task_text:
                    spin = "|/-\\"[int(time.time() * 4) % 4]
                    self._box(scr, h, w, f"working {spin}", [(self.task_text, 0)], " please wait ",
                              width=min(w - 4, max(50, len(self.task_text) + 6)))
                scr.refresh()
                k = scr.getch()
                if k != -1 and m is not None:
                    r = m.handle(k, max(1, h - 10))
                    if r:
                        self.modal = None
                        m.finish(r[1])

    os.environ.setdefault("ESCDELAY", "25")
    os.makedirs(cfg.home, mode=0o700, exist_ok=True)
    s = Screen()
    curses.wrapper(s.main)
    return bool(s.result) and os.path.exists(cfg.keystore)
