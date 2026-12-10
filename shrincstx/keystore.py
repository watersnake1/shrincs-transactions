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

from test_framework.crypto import shrincs
from test_framework.p2mr import KEY_TYPE_SHRINCS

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


class Keystore:
    def __init__(self, path):
        self.path = path
        self._sk_cache = {}

    # --- file handling ---
    @contextlib.contextmanager
    def _locked(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), mode=0o700, exist_ok=True)
        with open(f"{self.path}.lock", "a") as lockf:
            fcntl.flock(lockf, fcntl.LOCK_EX)
            try:
                yield self._read()
            finally:
                fcntl.flock(lockf, fcntl.LOCK_UN)

    def _read(self):
        if not os.path.exists(self.path):
            return {"format": "shrincstx-keystore", "version": 1, "keys": {}, "secrets": {}}
        with open(self.path) as f:
            return json.load(f)

    def _write(self, data):
        atomic_write_json(self.path, data)

    # --- keys ---
    def new_key(self, key_id, structure=DEFAULT_STRUCTURE, seed=None):
        """Create a SHRINCS key from 48 fresh random bytes; returns the 49-byte typed public key."""
        seed = seed or os.urandom(48)
        sk, pk = self._keygen(seed, structure)
        with self._locked() as data:
            if key_id in data["keys"]:
                raise KeystoreError(f"key {key_id!r} already exists")
            data["keys"][key_id] = {
                "seed": seed.hex(),
                "structure": list(structure),
                "pubkey": pk.hex(),
                "next_counter": 0,
                "created": _now(),
                "used": [],
            }
            self._write(data)
        self._sk_cache[key_id] = sk
        return bytes([KEY_TYPE_SHRINCS]) + pk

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
        """The 49-byte key as pushed in a 0xc2 leaf: type byte 0x01 + 48-byte SHRINCS key."""
        return bytes([KEY_TYPE_SHRINCS]) + bytes.fromhex(self.entry(key_id)["pubkey"])

    def find_by_pubkey(self, typed_pubkey):
        raw = bytes(typed_pubkey)[1:].hex()
        for kid, e in self._read()["keys"].items():
            if e["pubkey"] == raw:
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
        if ctr is None:
            return STATELESS_SIG_SIZE + 1
        return stateful_sig_size(ctr, tuple(self.entry(key_id)["structure"])) + 1

    def _seckey(self, key_id, e):
        if key_id not in self._sk_cache:
            sk, pk = self._keygen(bytes.fromhex(e["seed"]), tuple(e["structure"]))
            if pk.hex() != e["pubkey"]:
                raise KeystoreError(f"key {key_id!r}: seed does not match stored public key")
            self._sk_cache[key_id] = sk
        return self._sk_cache[key_id]

    def sign(self, key_id, msg, *, stateless=False, note="", expect_counter=False):
        """SHRINCS-sign msg (empty context). Returns (signature without hash type, counter or None).

        expect_counter: the counter (or None for stateless) the caller planned for, e.g. to size the
        fee. If the key moved on meanwhile, CounterMoved is raised before anything is reserved."""
        with self._locked() as data:
            e = data["keys"].get(key_id)
            if e is None:
                raise KeystoreError(f"no key {key_id!r} in {self.path}")
            sk = self._seckey(key_id, e)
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
        sig = shrincs.shrincs_sign(msg, b"", sk, ctr, None)
        if not isinstance(sig, bytes):
            raise KeystoreError(f"signing failed: {sig}")
        return sig, ctr

    # --- other secrets (e.g. random lock passwords) ---
    def put_secret(self, name, value_hex):
        with self._locked() as data:
            data.setdefault("secrets", {})[name] = value_hex
            self._write(data)

    def get_secret(self, name):
        return self._read().get("secrets", {}).get(name)


def verify(typed_pubkey, msg, sig):
    """Check a SHRINCS signature (no hash type byte) against a 49-byte typed public key."""
    typed_pubkey = bytes(typed_pubkey)
    if len(typed_pubkey) != 49 or typed_pubkey[0] != KEY_TYPE_SHRINCS:
        return False
    return shrincs.shrincs_verify(msg, sig, b"", typed_pubkey[1:])
