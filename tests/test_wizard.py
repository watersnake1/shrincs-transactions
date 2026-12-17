"""The first-run wizard (create, restore from words, restore from a backup file), app mode, and the encrypted
backup. The wizard runs through a scripted io instead of curses; no node is started."""
import os
import re
import unittest
from unittest import mock

from fakes import FakeEsplora, FakeNode, tmpdir  # noqa: F401

from shrincstx import backup, config, wizard
from shrincstx.keystore import Keystore
from shrincstx.locks import common
from shrincstx.locks.common import Ctx, Lock

FAST = 2 ** 10
PW = "correct horse battery"


class ScriptIO:
    """Answers the wizard: confirms/chooses from lists, forms from callables (title, fields, error) -> dict."""

    def __init__(self, choose, forms, confirms=(True,)):
        self.chooses, self.forms, self.confirms = list(choose), list(forms), list(confirms)
        self.shown, self.progressed, self.errors, self.words = [], [], [], None

    def confirm(self, title, lines):
        return self.confirms.pop(0)

    def choose(self, title, options):
        return self.chooses.pop(0)

    def show(self, title, lines):
        self.shown.append((title, lines))
        found = [w for line in lines for w in re.findall(r"\d+\. (\w+)", line)]
        if len(found) == 24:  # the phrase, in three columns: 1-8, 9-16, 17-24
            self.words = [found[3 * (i % 8) + i // 8] for i in range(24)]

    def form(self, title, fields, values=None, error=None, intro=()):
        if error:
            self.errors.append(error)
        return self.forms.pop(0)(self, title, fields)

    def progress(self, text):
        self.progressed.append(text)


def check_words(io, title, fields):
    assert title == "Check your recovery phrase", title
    return {f.key: io.words[int(f.key[1:])] for f in fields}


def password(io, title, fields):
    return {"password": PW, "again": PW}


def options(delay="4d", kind="shrincs"):
    return lambda io, title, fields: {"kind": kind, "delay": delay, "lightning": "no", "proposal": "dual-leaf"}


class AppHome:
    def __init__(self):
        self.tmp = tmpdir()
        self.env = mock.patch.dict(os.environ, {"SHRINCSNET_HOME": self.tmp.name, "SHRINCSNET_MANAGED_NODE": "0"})

    def __enter__(self):
        self.env.start()
        return config.load()

    def __exit__(self, *a):
        self.env.stop()
        self.tmp.cleanup()


class WizardTest(unittest.TestCase):
    def tearDown(self):
        Keystore.password_hook = None

    def test_app_mode_paths(self):
        with AppHome() as cfg:
            self.assertTrue(cfg.app)
            self.assertEqual(cfg.keystore, os.path.join(cfg.home, "keys", "keystore.json"))
            self.assertEqual(cfg.locks_dir, os.path.join(cfg.home, "locks"))
            config.save_setting("SHRINCSNET_LIGHTNING", "1")
            config.save_setting("SHRINCSNET_LIGHTNING", "0")
            self.assertEqual(config.load().setting("SHRINCSNET_LIGHTNING"), "0")
            with open(config.settings_file()) as f:
                self.assertEqual(f.read().count("SHRINCSNET_LIGHTNING"), 1)

    def test_create(self):
        with AppHome() as cfg:
            wrong = lambda io, t, f: {x.key: "zoo" for x in f}  # noqa: E731
            io = ScriptIO(["create"], [wrong, check_words, password, options("4d")])
            res = wizard.setup(cfg, io, scrypt_n=FAST)
            self.assertEqual(res["title"], "your wallet is ready")
            self.assertIn("is not right", io.errors[0])
            ks = Keystore(cfg.keystore)
            self.assertTrue(ks.encrypted)
            self.assertEqual(ks.mnemonic()[0], " ".join(io.words))
            w = Lock.load(cfg, cfg.p2mr_wallet)
            self.assertEqual(w.address, res["address"])
            self.assertEqual(w.data["recovery_blocks"], common.parse_delay("4d"))
            self.assertEqual(ks.entry(w.key_id("main"))["path"], "wallet/1/main")
            self.assertEqual(cfg.setting("SHRINCSNET_LIGHTNING"), "0")
            ks.lock()
            self.assertTrue(Keystore(cfg.keystore, require_encrypted=True).is_locked)

    def test_password_rules_and_quit(self):
        with AppHome() as cfg:
            short = lambda io, t, f: {"password": "short", "again": "short"}  # noqa: E731
            differ = lambda io, t, f: {"password": PW, "again": PW + "x"}  # noqa: E731
            io = ScriptIO(["create"], [check_words, short, differ, lambda io, t, f: None])
            self.assertIsNone(wizard.setup(cfg, io, scrypt_n=FAST))
            self.assertIn("10 characters", io.errors[0])
            self.assertIn("differ", io.errors[1])
            self.assertFalse(os.path.exists(cfg.keystore))
            self.assertIsNone(wizard.setup(cfg, ScriptIO([], [], confirms=[False])))

    def test_restore_from_words_and_from_backup(self):
        node = FakeNode()
        keep = tmpdir()
        self.addCleanup(keep.cleanup)
        with AppHome() as cfg:
            io = ScriptIO(["create"], [check_words, password, options("576")])
            wizard.setup(cfg, io, scrypt_n=FAST)
            words = " ".join(io.words)
            first = Lock.load(cfg, cfg.p2mr_wallet)
            node.add_utxo("ab" * 32, 0, 80_000, first.spk)
            pwlock_secret = "c0ffee"
            Keystore(cfg.keystore).put_secret("lock-x", pwlock_secret)
            bfile = os.path.join(keep.name, "b.backup")
            backup.export(cfg.home, bfile, PW, scrypt_n=FAST)
        with AppHome() as cfg:
            typed = lambda io, t, f: {"words": words.upper(), "passphrase": ""}  # noqa: E731
            res = wizard.setup(cfg, ScriptIO(["words"], [typed, password, options("576")]),
                               scrypt_n=FAST, node=node, esplora=FakeEsplora(node))
            self.assertIn("80000 sats in 1 coin(s)", res["found"][0])
            self.assertEqual(Lock.load(cfg, f"{cfg.p2mr_wallet}.gen1").address, first.address)
            self.assertEqual(cfg.setting("SHRINCSNET_RESTORE_PENDING"), "0")
        with AppHome() as cfg:
            bad = lambda io, t, f: {"path": bfile, "password": "wrong password"}  # noqa: E731
            good = lambda io, t, f: {"path": bfile, "password": PW}  # noqa: E731
            io = ScriptIO(["backup"], [bad, good])
            res = wizard.setup(cfg, io)
            self.assertIn("wrong password", io.errors[0])
            self.assertEqual(res["title"], "backup restored")
            ks = Keystore(cfg.keystore)
            self.assertEqual(ks.get_secret("lock-x"), pwlock_secret)
            self.assertTrue(all(ks.next_counter(k) is None for k in ks.ids()))  # stateless only
            self.assertEqual(common.wallet_lock(Ctx(cfg, keystore=ks)).address, first.address)


if __name__ == "__main__":
    unittest.main()
