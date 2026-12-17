"""Encrypted keystore (version 2), recovery phrase, derivation and restore. Offline."""
import hashlib
import json
import os
import unittest

from fakes import FakeEsplora, FakeNode, tmpdir  # noqa: F401  (fakes sets up sys.path)

from shrincstx import config, pqwallet, restore, seed
from shrincstx.keystore import BadPassword, KIND_HYBRID, Keystore, KeystoreError, KeystoreLocked, verify
from shrincstx.locks import common
from shrincstx.locks.common import Ctx, Lock

FAST = 2 ** 10  # scrypt cost for tests
MSG = hashlib.sha256(b"message").digest()

# BIP39 test vectors (trezor/python-mnemonic vectors.json, passphrase "TREZOR")
VECTORS = [
    ("00" * 32, "abandon " * 23 + "art",
     "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"),
    ("7f" * 32, "legal winner thank year wave sausage worth useful " * 2 + "legal winner thank year wave sausage worth title",
     "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87"),
    ("00" * 16, "abandon " * 11 + "about",
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"),
]


class SeedTest(unittest.TestCase):
    def test_bip39_vectors(self):
        for ent, words, master in VECTORS:
            self.assertEqual(seed.entropy_to_mnemonic(bytes.fromhex(ent)), words.strip())
            self.assertEqual(seed.mnemonic_to_entropy(words), bytes.fromhex(ent))
            self.assertEqual(seed.master_seed(words, "TREZOR").hex(), master)

    def test_checks(self):
        m = seed.new_mnemonic()
        self.assertEqual(len(m.split()), 24)
        self.assertEqual(seed.check("  " + m.upper() + " "), m)
        with self.assertRaisesRegex(seed.SeedError, "checksum"):
            seed.check(VECTORS[0][1].replace("art", "zoo"))
        with self.assertRaisesRegex(seed.SeedError, "not in the BIP39 list"):
            seed.check(VECTORS[0][1].replace("art", "artz"))
        with self.assertRaisesRegex(seed.SeedError, "23 words"):
            seed.check(" ".join(m.split()[:23]))
        self.assertEqual(seed.complete("zo"), ["zone", "zoo"])

    def test_derivation_is_deterministic_and_separated(self):
        master = seed.master_seed(VECTORS[0][1])
        self.assertEqual(seed.derive(master, "wallet/1/main"), seed.derive(master, "wallet/1/main"))
        self.assertNotEqual(seed.derive(master, "wallet/1/main"), seed.derive(master, "wallet/1/backup"))
        self.assertEqual(len(seed.derive(master, "x")), 48)


class KeystoreV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.path = os.path.join(self.tmp.name, "keystore.json")
        Keystore.password_hook = None

    def tearDown(self):
        Keystore.password_hook = None
        self.tmp.cleanup()

    def test_secrets_are_encrypted_and_bound_to_their_key(self):
        ks = Keystore.create(self.path, "a long password", mnemonic=VECTORS[0][1], scrypt_n=FAST)
        pk = ks.new_key("a", path="wallet/1/main")
        hk = ks.new_key("h", kind=KIND_HYBRID)
        ks.put_secret("pw", "c0ffee")
        with open(self.path) as f:
            raw = f.read()
        data = json.loads(raw)
        for e in data["keys"].values():
            self.assertFalse({"seed", "p521_seckey", "secp256k1_seckey"} & set(e))
        self.assertNotIn("c0ffee", raw)
        self.assertNotIn("abandon", raw)
        self.assertEqual(pk, ks.derived_pubkey("wallet/1/main"))
        sig, ctr = ks.sign("a", MSG)
        self.assertTrue(verify(pk, MSG, sig))
        self.assertEqual(ctr, 0)
        self.assertTrue(verify(hk, MSG, ks.sign("h", MSG)[0]))
        # swapping two keys' sealed secrets is detected
        data["keys"]["a"]["enc"], data["keys"]["h"]["enc"] = data["keys"]["h"]["enc"], data["keys"]["a"]["enc"]
        with open(self.path, "w") as f:
            json.dump(data, f)
        with self.assertRaisesRegex(KeystoreError, "decryption failed"):
            Keystore(self.path).sign("a", MSG)

    def test_lock_unlock_hook_and_password_change(self):
        ks = Keystore.create(self.path, "first password", mnemonic=VECTORS[1][1], scrypt_n=FAST)
        ks.new_key("a")
        ks.put_secret("s", "ab")
        ks.lock()
        other = Keystore(self.path)
        self.assertTrue(other.is_locked)
        self.assertEqual(other.next_counter("a"), 0)  # public data needs no password
        with self.assertRaises(KeystoreLocked):
            other.sign("a", MSG)
        with self.assertRaises(BadPassword):
            other.unlock("wrong")
        Keystore.password_hook = lambda: "first password"
        self.assertEqual(other.get_secret("s"), "ab")
        self.assertEqual(other.mnemonic(), (VECTORS[1][1].strip(), ""))
        self.assertFalse(ks.is_locked)  # unlocking is per file, shared by every Keystore object
        other.change_password("first password", "second password")
        other.lock()
        Keystore.password_hook = None
        with self.assertRaises(BadPassword):
            other.unlock("first password")
        other.unlock("second password")
        self.assertEqual(other.sign("a", MSG)[1], 0)

    def test_idle_timeout_locks(self):
        ks = Keystore.create(self.path, "pw pw pw pw", scrypt_n=FAST)
        ks.new_key("a")
        try:
            Keystore.idle_seconds = 0.000001
            import time
            time.sleep(0.01)
            self.assertTrue(ks.is_locked)
        finally:
            Keystore.idle_seconds = None

    def test_plaintext_keystore_converts_and_keeps_counters(self):
        ks = Keystore(self.path)
        pk = ks.new_key("a")
        ks.sign("a", MSG)
        ks.sign("a", MSG)
        ks.put_secret("s", "ff")
        self.assertEqual(ks.encrypt("pw pw pw pw", scrypt_n=FAST), 1)
        ks.lock()
        ks.unlock("pw pw pw pw")
        self.assertEqual(ks.next_counter("a"), 2)
        self.assertEqual(ks.get_secret("s"), "ff")
        sig, ctr = ks.sign("a", MSG)
        self.assertEqual(ctr, 2)
        self.assertTrue(verify(pk, MSG, sig))
        with self.assertRaisesRegex(KeystoreError, "already encrypted"):
            ks.encrypt("x")

    def test_app_mode_refuses_plaintext(self):
        Keystore(self.path).new_key("a")
        with self.assertRaisesRegex(KeystoreError, "not encrypted"):
            Keystore(self.path, require_encrypted=True).ids()

    def test_restored_key_signs_statelessly(self):
        ks = Keystore.create(self.path, "pw pw pw pw", mnemonic=VECTORS[0][1], scrypt_n=FAST)
        pk = ks.new_key("r", path="wallet/1/main", restored=True)
        self.assertIsNone(ks.next_counter("r"))
        self.assertEqual(ks.expected_sig_size("r"), 5778)
        sig, ctr = ks.sign("r", MSG)
        self.assertIsNone(ctr)
        self.assertTrue(verify(pk, MSG, sig))


def _ctx(home, node, words):
    cfg = config.load()
    cfg.keys_dir = os.path.join(home, "keys")
    cfg.keystore = os.path.join(cfg.keys_dir, "keystore.json")
    cfg.locks_dir = os.path.join(home, "locks")
    cfg.p2mr_wallet = "wallet"
    cfg.use_explorer = False
    ks = Keystore.create(cfg.keystore, "pw pw pw pw", mnemonic=words, scrypt_n=FAST)
    return Ctx(cfg, node=node, esplora=FakeEsplora(node), keystore=ks)


class RestoreTest(unittest.TestCase):
    def test_restore_finds_coins_and_sweeps_them_into_a_fresh_generation(self):
        words = seed.new_mnemonic()
        node = FakeNode()
        with tmpdir() as old_home, tmpdir() as new_home:
            # the wallet's first life: generation 1, a coin at address #0 and one at address #2
            old = _ctx(old_home, node, words)
            w, made = pqwallet.init(old)
            self.assertTrue(made)
            self.assertEqual(old.keystore.entry("wallet-main")["path"], "wallet/1/main")
            pqwallet.new_address(old)
            a2 = Lock.load(old.cfg, pqwallet.new_address(old)["lock_file"].split("/")[-1][:-5])
            node.add_utxo("11" * 32, 0, 50_000, w.spk)
            node.add_utxo("22" * 32, 1, 70_000, a2.spk)
            old.keystore.sign("wallet-main", MSG)  # its first life used counter 0

            new = _ctx(new_home, node, words)
            res = restore.restore(new, kinds=("shrincs",))
            self.assertIn("generation 1: 120000 sats in 2 coin(s)", res["found"][0])
            g1 = Lock.load(new.cfg, "wallet.gen1")
            self.assertEqual(g1.address, w.address)
            self.assertIsNone(new.keystore.next_counter("wallet-main"))  # stateless only
            wallet = common.wallet_lock(new)
            self.assertEqual(wallet.data["params"]["generation"], 1 + 1 + restore.SKIP)
            self.assertEqual(new.keystore.next_counter(wallet.key_id("main")), 0)
            self.assertEqual(sorted(u.sats for u in pqwallet.utxos(new, g1)), [50_000, 70_000])

            sw = pqwallet.sweep_retired(new, fee_rate=1.0)
            self.assertIn("wallet.gen1: 120000 sats in 2 coin(s)", sw["moved"][0])
            self.assertIsNone(new.keystore.entry("wallet-main")["used"][-1]["counter"])
            with self.assertRaisesRegex(Exception, "exists already"):
                restore.restore(new, kinds=("shrincs",))

    def test_restore_with_nothing_found_makes_a_fresh_wallet(self):
        with tmpdir() as home:
            ctx = _ctx(home, FakeNode(), seed.new_mnemonic())
            res = restore.restore(ctx, kinds=("shrincs",))
            self.assertEqual(res["found"], "nothing")
            self.assertEqual(common.wallet_lock(ctx).data["params"]["generation"], 1 + restore.SKIP)


if __name__ == "__main__":
    unittest.main()
