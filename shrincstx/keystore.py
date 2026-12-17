"""SHRINCS keystore with durable one-time counters.

A SHRINCS key signs statefully with a counter that must never be used twice: two
different messages signed under one counter leak the one-time key. So a counter is
reserved (written and fsynced to disk) *before* it signs, under an exclusive file
lock. A crash can then waste a counter but never reuse one. Never copy or restore an
old keystore file onto a machine that signs: a restored file has stale counters.
Keys whose counters are used up, or that were restored from a backup, sign statelessly.
"""
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import time

from test_framework import key as secp256k1
from test_framework.crypto import p521, shrincs
from test_framework.p2mr import KEY_TYPE_HYBRID_SECP256K1, KEY_TYPE_SHRINCS, generate_secp256k1_key

# Unbalanced FXMSS tree of depth 64: counters 0..64, i.e. 65 stateful signatures,
# the same structure as the SHRINCSnet web wallet and MCP server.
DEFAULT_STRUCTURE = (0, 64)


class KeystoreError(RuntimeError):
    pass


class CounterMoved(KeystoreError):
    """The key's next counter changed between fee planning and signing (another process signed)."""


def max_counter(structure):
    shape, depth = structure
    return depth if shape == 0 else (1 << depth) - 1


def stateful_sig_size(counter, structure=DEFAULT_STRUCTURE):
    """Size of a stateful SHRINCS signature (no hash type byte) for a counter.

    Encoding: height(1) || R(16) || leaf index (ceil(depth/8)) || WOTS+C (2 + 32*16) || auth path (16*depth),
    where an unbalanced tree's counter q uses the leaf at depth min(q + 1, d)."""
    shape, d = structure
    if shape == 0:
        depth = min(counter + 1, d)
    else:
        depth = d
    return 1 + 16 + (min(depth, 64) + 7) // 8 + 2 + 32 * 16 + 16 * depth


STATELESS_SIG_SIZE = 5777

# Key kinds. "hybrid" is PQC key type 0x07: SHRINCS + P-521 + secp256k1 (147-byte key); a signature is
# BIP340(m)[64] || P521(m || secp)[132] || SHRINCS(m || secp || p521) || hash type, weakest first, so a
# weaker signature cannot be swapped out without the stronger keys. All three must verify.
KIND_SHRINCS = "shrincs"
KIND_HYBRID = "hybrid"
KINDS = (KIND_SHRINCS, KIND_HYBRID)
KEY_TYPE_OF_KIND = {KIND_SHRINCS: KEY_TYPE_SHRINCS, KIND_HYBRID: KEY_TYPE_HYBRID_SECP256K1}
PUBKEY_SIZE = {KEY_TYPE_SHRINCS: 49, KEY_TYPE_HYBRID_SECP256K1: 1 + 48 + p521.PUBKEY_SIZE + 32}  # 49, 147
HYBRID_CLASSICAL_SIG_SIZE = 64 + p521.SIGNATURE_SIZE  # 196 bytes in front of the SHRINCS part


def kind_of_pubkey(typed_pubkey):
    t = bytes(typed_pubkey)[:1]
    for kind, kt in KEY_TYPE_OF_KIND.items():
        if t == bytes([kt]) and len(typed_pubkey) == PUBKEY_SIZE[kt]:
            return kind
    return None


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _fsync_dir(path):
    fd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_json(path, obj, mode=0o600):
    """Write JSON to a temp file, fsync it, rename over `path`, fsync the folder."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(path)


SECRET_FIELDS = ("seed", "p521_seckey", "secp256k1_seckey")
SCRYPT_N = 2 ** 17  # 128 MiB of memory, about half a second: the password is the only thing between a stolen file and the keys


class KeystoreLocked(KeystoreError):
    """The keystore is encrypted and no password was given."""


class BadPassword(KeystoreError):
    pass


# Unlocked data keys, shared by every Keystore object of the same file: {realpath: {"dek", "at"}}.
_UNLOCKED = {}


def _aead(key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def _seal(key, plaintext, aad):
    nonce = os.urandom(12)
    return (nonce + _aead(key).encrypt(nonce, plaintext, aad)).hex()


def _open(key, blob_hex, aad, what):
    from cryptography.exceptions import InvalidTag
    b = bytes.fromhex(blob_hex)
    try:
        return _aead(key).decrypt(b[:12], b[12:], aad)
    except InvalidTag:
        raise KeystoreError(f"{what}: decryption failed (the file was changed or entries were swapped)") from None


def _kek(password, kdf):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(kdf["salt"]), n=kdf["n"], r=kdf["r"], p=kdf["p"],
                          maxmem=256 * 1024 * 1024, dklen=32)


def _key_aad(key_id, e):
    return f"shrincstx/key/{key_id}/{e['pubkey']}".encode()


AAD_DEK, AAD_MASTER, AAD_MNEMONIC = b"shrincstx/dek", b"shrincstx/master", b"shrincstx/mnemonic"


class Keystore:
    """SHRINCS keys and their counters in one JSON file.

    Version 1 keeps the secrets in plaintext (a repository checkout). Version 2 encrypts them: a random
    data key, wrapped with AES-256-GCM under scrypt(password), seals each key's secret fields (its seed,
    and a hybrid key's P-521 and secp256k1 keys) bound to the key id and public key, every other secret,
    and the recovery phrase. Public keys and counters stay readable, so reserving a counter before a
    signature is the same small fsynced write either way; signing needs the unlocked data key.

    password_hook: called (no arguments) when a secret is needed and the file is locked; returns the
    password, or None to give up. idle_seconds: forget the data key after that long without use."""

    password_hook = None
    idle_seconds = None

    def __init__(self, path, require_encrypted=False):
        self.path = path
        self.require_encrypted = require_encrypted
        self._sk_cache = {}

    # --- file handling ---
    @contextlib.contextmanager
    def _locked(self, read=True):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), mode=0o700, exist_ok=True)
        with open(f"{self.path}.lock", "a") as lockf:
            fcntl.flock(lockf, fcntl.LOCK_EX)
            try:
                yield self._read() if read else None
            finally:
                fcntl.flock(lockf, fcntl.LOCK_UN)

    def exists(self):
        return os.path.exists(self.path)

    def _read(self):
        if not os.path.exists(self.path):
            if self.require_encrypted:
                raise KeystoreError(f"no keystore at {self.path}: run the setup wizard (shrincs-wallet)")
            return {"format": "shrincstx-keystore", "version": 1, "keys": {}, "secrets": {}}
        with open(self.path) as f:
            data = json.load(f)
        if self.require_encrypted and not data.get("crypto"):
            raise KeystoreError(f"{self.path} is not encrypted: shrincs-wallet cli keystore encrypt")
        return data

    def _write(self, data):
        atomic_write_json(self.path, data)

    # --- encryption ---
    @property
    def encrypted(self):
        return os.path.exists(self.path) and bool(self._read().get("crypto"))

    def _rp(self):
        return os.path.realpath(self.path)

    @property
    def is_locked(self):
        if not self.encrypted:
            return False
        u = _UNLOCKED.get(self._rp())
        if u and self.idle_seconds and time.monotonic() - u["at"] > self.idle_seconds:
            self.lock()
            return True
        return u is None

    def unlock(self, password):
        data = self._read()
        c = data.get("crypto")
        if not c:
            return
        try:
            dek = _open(_kek(password, c["kdf"]), c["wrapped_dek"], AAD_DEK, "data key")
        except KeystoreError:
            raise BadPassword("wrong password") from None
        _UNLOCKED[self._rp()] = {"dek": dek, "at": time.monotonic()}

    def lock(self):
        _UNLOCKED.pop(self._rp(), None)
        self._sk_cache.clear()
        vars(self).pop("_derived_pk", None)

    def check_password(self, password):
        c = self._read().get("crypto")
        if not c:
            return True
        try:
            _open(_kek(password, c["kdf"]), c["wrapped_dek"], AAD_DEK, "data key")
            return True
        except KeystoreError:
            return False

    def _dek(self, data=None):
        """The data key (None for a plaintext keystore), asking password_hook if the file is locked."""
        data = data or self._read()
        if not data.get("crypto"):
            return None
        for _ in range(3):
            if not self.is_locked:
                u = _UNLOCKED[self._rp()]
                u["at"] = time.monotonic()
                return u["dek"]
            hook = vars(self).get("password_hook") or type(self).password_hook  # a plain function, not a method
            pw = hook() if hook else None
            if pw is None:
                raise KeystoreLocked("the keystore is locked: unlock it with your password")
            try:
                self.unlock(pw)
            except BadPassword:
                continue
        raise BadPassword("wrong password")

    @staticmethod
    def _new_crypto(password, scrypt_n):
        dek = os.urandom(32)
        kdf = {"name": "scrypt", "n": scrypt_n, "r": 8, "p": 1, "salt": os.urandom(16).hex()}
        return dek, {"cipher": "aes-256-gcm", "kdf": kdf, "wrapped_dek": _seal(_kek(password, kdf), dek, AAD_DEK)}

    @classmethod
    def create(cls, path, password, *, mnemonic=None, passphrase="", scrypt_n=SCRYPT_N):
        """A new encrypted keystore (version 2), unlocked; with a recovery phrase if given."""
        from . import seed as seedmod
        if os.path.exists(path) and Keystore(path)._read().get("keys"):
            raise KeystoreError(f"{path} already holds keys")
        dek, crypto = cls._new_crypto(password, scrypt_n)
        data = {"format": "shrincstx-keystore", "version": 2, "crypto": crypto, "keys": {}, "secrets": {},
                "created": _now()}
        if mnemonic:
            words = seedmod.check(mnemonic)
            data["mnemonic"] = _seal(dek, json.dumps({"words": words, "passphrase": passphrase}).encode(), AAD_MNEMONIC)
            data["master"] = _seal(dek, seedmod.master_seed(words, passphrase), AAD_MASTER)
        ks = cls(path, require_encrypted=True)
        with ks._locked(read=False):
            ks._write(data)
        _UNLOCKED[ks._rp()] = {"dek": dek, "at": time.monotonic()}
        return ks

    def encrypt(self, password, scrypt_n=SCRYPT_N):
        """Turn a plaintext (version 1) keystore into an encrypted one, keeping every counter."""
        with self._locked() as data:
            if data.get("crypto"):
                raise KeystoreError("the keystore is already encrypted")
            dek, data["crypto"] = self._new_crypto(password, scrypt_n)
            for kid, e in data["keys"].items():
                sec = {f: e.pop(f) for f in SECRET_FIELDS if f in e}
                e["enc"] = _seal(dek, json.dumps(sec).encode(), _key_aad(kid, e))
            data["secrets"] = {n: _seal(dek, v.encode(), f"shrincstx/secret/{n}".encode())
                               for n, v in data.get("secrets", {}).items()}
            data["version"] = 2
            self._write(data)
        _UNLOCKED[self._rp()] = {"dek": dek, "at": time.monotonic()}
        return len(data["keys"])

    def change_password(self, old, new, scrypt_n=None):
        with self._locked() as data:
            c = data.get("crypto")
            if not c:
                raise KeystoreError("the keystore is not encrypted")
            try:
                dek = _open(_kek(old, c["kdf"]), c["wrapped_dek"], AAD_DEK, "data key")
            except KeystoreError:
                raise BadPassword("wrong password") from None
            kdf = dict(c["kdf"], salt=os.urandom(16).hex(), n=scrypt_n or c["kdf"]["n"])
            c["kdf"], c["wrapped_dek"] = kdf, _seal(_kek(new, kdf), dek, AAD_DEK)
            self._write(data)

    # --- recovery phrase ---
    def has_master(self):
        return bool(self._read().get("master"))

    def _master(self, data=None):
        data = data or self._read()
        if not data.get("master"):
            return None
        return _open(self._dek(data), data["master"], AAD_MASTER, "recovery phrase seed")

    def mnemonic(self):
        """(words, passphrase) of the recovery phrase, or None."""
        data = self._read()
        if not data.get("mnemonic"):
            return None
        m = json.loads(_open(self._dek(data), data["mnemonic"], AAD_MNEMONIC, "recovery phrase"))
        return m["words"], m.get("passphrase", "")

    # --- secret fields of a key ---
    def _secrets(self, key_id, e, data=None):
        if "enc" in e:
            return json.loads(_open(self._dek(data), e["enc"], _key_aad(key_id, e), f"key {key_id!r}"))
        return {f: e[f] for f in SECRET_FIELDS if f in e}

    def secret_field(self, key_id, name):
        return self._secrets(key_id, self.entry(key_id)).get(name)

    # --- keys ---
    def new_key(self, key_id, structure=DEFAULT_STRUCTURE, seed=None, kind=KIND_SHRINCS, path=None, restored=False):
        """Create a key; returns the typed public key as pushed in a 0xc2 leaf.

        With `path` and a recovery phrase in the keystore, the key derives from the phrase (seed.derive);
        otherwise it comes from fresh randomness. kind "shrincs": key type 0x01 (49 B). kind "hybrid":
        key type 0x07 (147 B), adding a P-521 and a secp256k1 key whose signatures must verify too.
        restored: the key existed before (re-derived from the phrase): its counters may have been used,
        so it signs statelessly only."""
        from . import seed as seedmod
        if kind not in KINDS:
            raise KeystoreError(f"unknown key kind {kind!r} (choose {', '.join(KINDS)})")
        data = self._read()
        dek = self._dek(data)
        master = self._master(data) if path and seed is None else None
        if path and seed is None and master is None:
            path = None  # no phrase (a legacy keystore): random, as before
        rand = (lambda p, n: seedmod.derive(master, p, n)) if master else (lambda p, n: os.urandom(n))
        seed = seed or rand(path, 48)
        sk, pk = self._keygen(seed, structure)
        entry = {
            "kind": kind,
            "structure": list(structure),
            "pubkey": pk.hex(),
            "next_counter": max_counter(tuple(structure)) + 1 if restored else 0,
            "created": _now(),
            "used": [],
        }
        if path:
            entry["path"] = path
        if restored:
            entry["restored"] = True
        secrets = {"seed": seed.hex()}
        if kind == KIND_HYBRID:
            p521_sk, p521_pk = p521.generate_key(rand(f"{path}/p521", 64))
            secp_sk, secp_pk = generate_secp256k1_key(rand(f"{path}/secp256k1", 32))
            entry.update({"p521_pubkey": p521_pk.hex(), "secp256k1_pubkey": secp_pk.hex()})
            secrets.update({"p521_seckey": p521_sk.hex(), "secp256k1_seckey": secp_sk.hex()})
        if dek is not None:
            entry["enc"] = _seal(dek, json.dumps(secrets).encode(), _key_aad(key_id, entry))
        else:
            entry.update(secrets)
        with self._locked() as data:
            if key_id in data["keys"]:
                raise KeystoreError(f"key {key_id!r} already exists")
            data["keys"][key_id] = entry
            self._write(data)
        self._sk_cache[key_id] = sk
        return _typed_pubkey(entry)

    def derived_seed(self, path, size=48):
        from . import seed as seedmod
        master = self._master()
        if master is None:
            raise KeystoreError("this keystore has no recovery phrase")
        return seedmod.derive(master, path, size)

    def derived_pubkey(self, path, kind=KIND_SHRINCS, structure=DEFAULT_STRUCTURE):
        """The typed public key a path would give, without storing anything (for restore scans)."""
        from . import seed as seedmod
        master = self._master()
        if master is None:
            raise KeystoreError("this keystore has no recovery phrase")
        cache = vars(self).setdefault("_derived_pk", {})
        if (path, structure) not in cache:
            cache[(path, structure)] = self._keygen(seedmod.derive(master, path, 48), structure)[1]
        e = {"kind": kind, "pubkey": cache[(path, structure)].hex()}
        if kind == KIND_HYBRID:
            e["p521_pubkey"] = p521.generate_key(seedmod.derive(master, f"{path}/p521", 64))[1].hex()
            e["secp256k1_pubkey"] = generate_secp256k1_key(seedmod.derive(master, f"{path}/secp256k1", 32))[1].hex()
        return _typed_pubkey(e)

    @staticmethod
    def _keygen(seed, structure):
        # The raw 48-byte seed goes straight to shrincs_keygen (the test framework's
        # ShrincsKey hashes its seed first; we don't, matching the BDK/web wallets).
        result = shrincs.shrincs_keygen(seed, bytes(structure))
        if not isinstance(result, tuple):
            raise KeystoreError(f"keygen failed: {result}")
        return result

    def has(self, key_id):
        return key_id in self._read()["keys"]

    def ids(self):
        return list(self._read()["keys"])

    def entry(self, key_id):
        keys = self._read()["keys"]
        if key_id not in keys:
            raise KeystoreError(f"no key {key_id!r} in {self.path}")
        return keys[key_id]

    def pubkey(self, key_id):
        """The typed key as pushed in a 0xc2 leaf: 0x01 || SHRINCS (49 B), or
        0x07 || SHRINCS || P-521 || secp256k1 x-only (147 B)."""
        return _typed_pubkey(self.entry(key_id))

    def kind(self, key_id):
        return self.entry(key_id).get("kind", KIND_SHRINCS)

    def key_type(self, key_id):
        """The key type byte, which is also the key_version in the signature hash."""
        return KEY_TYPE_OF_KIND[self.kind(key_id)]

    def find_by_pubkey(self, typed_pubkey):
        typed_pubkey = bytes(typed_pubkey)
        for kid, e in self._read()["keys"].items():
            if _typed_pubkey(e) == typed_pubkey:
                return kid
        return None

    def next_counter(self, key_id):
        """The counter the next stateful signature would use, or None if the key must sign statelessly."""
        e = self.entry(key_id)
        n = e["next_counter"]
        return n if n <= max_counter(tuple(e["structure"])) else None

    def expected_sig_size(self, key_id, stateless=False):
        """Size of the next signature of this key, with the hash type byte (for fee estimation)."""
        ctr = None if stateless else self.next_counter(key_id)
        extra = HYBRID_CLASSICAL_SIG_SIZE if self.kind(key_id) == KIND_HYBRID else 0
        if ctr is None:
            return extra + STATELESS_SIG_SIZE + 1
        return extra + stateful_sig_size(ctr, tuple(self.entry(key_id)["structure"])) + 1

    def _seckey(self, key_id, e, secrets):
        if key_id not in self._sk_cache:
            sk, pk = self._keygen(bytes.fromhex(secrets["seed"]), tuple(e["structure"]))
            if pk.hex() != e["pubkey"]:
                raise KeystoreError(f"key {key_id!r}: seed does not match stored public key")
            self._sk_cache[key_id] = sk
        return self._sk_cache[key_id]

    def sign(self, key_id, msg, *, stateless=False, note="", expect_counter=False):
        """Sign msg (a signature hash). Returns (signature without hash type, counter or None).

        SHRINCS keys: SHRINCS(msg), empty context. Hybrid keys: secp256k1 || P-521 || SHRINCS, each
        part signing msg followed by the parts before it; the counter belongs to the SHRINCS part.

        expect_counter: the counter (or None for stateless) the caller planned for, e.g. to size the
        fee. If the key moved on meanwhile, CounterMoved is raised before anything is reserved."""
        self._dek()  # unlock (may ask for the password) before taking the file lock
        with self._locked() as data:
            e = data["keys"].get(key_id)
            if e is None:
                raise KeystoreError(f"no key {key_id!r} in {self.path}")
            secrets = self._secrets(key_id, e, data)
            sk = self._seckey(key_id, e, secrets)
            ctr = None
            if not stateless and e["next_counter"] <= max_counter(tuple(e["structure"])):
                ctr = e["next_counter"]
            if expect_counter is not False and ctr != expect_counter:
                raise CounterMoved(f"key {key_id!r}: planned counter {expect_counter}, next is {ctr}")
            if ctr is not None:
                # Reserve the counter durably BEFORE signing with it.
                e["next_counter"] = ctr + 1
            e["used"].append({"counter": ctr, "msg_sha256": hashlib.sha256(msg).hexdigest(), "note": note, "at": _now()})
            self._write(data)
        prefix = b""
        if e.get("kind") == KIND_HYBRID:
            # Weakest first; each part covers the sighash and every part before it.
            secp_sig = secp256k1.sign_schnorr(bytes.fromhex(secrets["secp256k1_seckey"]), msg, aux=os.urandom(32))
            p521_sig = p521.sign_schnorr(bytes.fromhex(secrets["p521_seckey"]), msg + secp_sig, aux=os.urandom(32))
            prefix = secp_sig + p521_sig
        sig = shrincs.shrincs_sign(msg + prefix, b"", sk, ctr, None)
        if not isinstance(sig, bytes):
            raise KeystoreError(f"signing failed: {sig}")
        return prefix + sig, ctr

    # --- other secrets (e.g. random lock passwords, Lightning node seeds) ---
    def put_secret(self, name, value_hex):
        dek = self._dek()
        with self._locked() as data:
            data.setdefault("secrets", {})[name] = (
                _seal(dek, value_hex.encode(), f"shrincstx/secret/{name}".encode()) if dek else value_hex)
            self._write(data)

    def get_secret(self, name):
        data = self._read()
        v = data.get("secrets", {}).get(name)
        if v is None or not data.get("crypto"):
            return v
        return _open(self._dek(data), v, f"shrincstx/secret/{name}".encode(), f"secret {name!r}").decode()


def _typed_pubkey(e):
    shr = bytes([KEY_TYPE_SHRINCS]) + bytes.fromhex(e["pubkey"])
    if e.get("kind", KIND_SHRINCS) == KIND_HYBRID:
        return (bytes([KEY_TYPE_HYBRID_SECP256K1]) + bytes.fromhex(e["pubkey"]) + bytes.fromhex(e["p521_pubkey"])
                + bytes.fromhex(e["secp256k1_pubkey"]))
    return shr


def verify(typed_pubkey, msg, sig):
    """Check a signature (no hash type byte) for a typed 0xc2 key: SHRINCS (0x01) or hybrid (0x07)."""
    typed_pubkey, sig = bytes(typed_pubkey), bytes(sig)
    kind = kind_of_pubkey(typed_pubkey)
    if kind == KIND_SHRINCS:
        return shrincs.shrincs_verify(msg, sig, b"", typed_pubkey[1:])
    if kind == KIND_HYBRID:
        shr_pk, p521_pk, secp_pk = typed_pubkey[1:49], typed_pubkey[49:115], typed_pubkey[115:147]
        if len(sig) <= HYBRID_CLASSICAL_SIG_SIZE:
            return False
        secp_sig, p521_sig, shr_sig = sig[:64], sig[64:196], sig[196:]
        return (secp256k1.verify_schnorr(secp_pk, secp_sig, msg)
                and p521.verify_schnorr(p521_pk, p521_sig, msg + secp_sig)
                and shrincs.shrincs_verify(msg + secp_sig + p521_sig, shr_sig, b"", shr_pk))
    return False
