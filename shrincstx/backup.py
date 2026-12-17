"""Encrypted backup of what the recovery phrase cannot bring back.

The phrase restores the default wallet. Lock files (password and multisig locks, attestation vaults,
named wallets), their random keys, PSBTs and Lightning channel state are not derivable, so this exports
them: keys/ (the keystore, still encrypted inside), locks/, psbts/ and ln/<node>/ (channels, keys,
seed) as one tar archive, sealed with AES-256-GCM under scrypt(password).

Importing a backup marks every key in it as restored, so each one signs statelessly from then on: the
copy's counters are as old as the backup, and the original may have signed with later ones. Move the
coins to fresh keys afterwards (wallet rotate, spend the locks). Lightning channels from a backup are
for recovery only: a channel restored from old state can be punished if its old state is broadcast."""
import io
import json
import os
import tarfile

from .keystore import SCRYPT_N, AAD_DEK, KeystoreError, _kek, _open, _seal  # noqa: F401
from . import keystore as keystore_mod

FORMAT = "shrincs-wallet-backup"
AAD = b"shrincs-wallet/backup"
PARTS = ("keys", "locks", "psbts", "ln")
SKIP_NAMES = {"pqln.pid", "stdout.log", "node.log"}


def _tar(root):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for part in PARTS:
            path = os.path.join(root, part)
            if os.path.exists(path):
                t.add(path, arcname=part, filter=lambda ti: None if os.path.basename(ti.name) in SKIP_NAMES
                      or ti.name.endswith((".lock", ".tmp")) else ti)
    return buf.getvalue()


def export(root, out_path, password, scrypt_n=SCRYPT_N):
    """Write the sealed archive of root's keys/, locks/, psbts/ and ln/ to out_path (mode 600)."""
    kdf = {"name": "scrypt", "n": scrypt_n, "r": 8, "p": 1, "salt": os.urandom(16).hex()}
    data = _tar(root)
    doc = {"format": FORMAT, "version": 1, "cipher": "aes-256-gcm", "kdf": kdf,
           "data": _seal(_kek(password, kdf), data, AAD)}
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    return len(data)


def read(path, password):
    with open(path) as f:
        doc = json.load(f)
    if doc.get("format") != FORMAT:
        raise KeystoreError(f"{path} is not a {FORMAT} file")
    try:
        return _open(_kek(password, doc["kdf"]), doc["data"], AAD, "backup")
    except KeystoreError:
        raise KeystoreError("wrong password, or the backup file is damaged") from None


def restore(path, password, root, keystore_path):
    """Unpack a backup into root (which must hold no keystore yet) and mark every key restored."""
    if os.path.exists(keystore_path):
        raise KeystoreError(f"{keystore_path} exists: import a backup into a new app home only")
    data = read(path, password)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t.getmembers():
            if m.name.split("/")[0] not in PARTS or ".." in m.name.split("/") or m.issym() or m.islnk():
                raise KeystoreError(f"unexpected entry in the backup: {m.name}")
        t.extractall(root, filter="data")
    ks = keystore_mod.Keystore(keystore_path)
    n = mark_restored(ks)
    _mark_pqln_restored(os.path.join(root, "ln"))
    return n


def mark_restored(ks):
    """Every key of the keystore signs statelessly from now on (its counters may be stale)."""
    with ks._locked() as data:
        for e in data["keys"].values():
            e["next_counter"] = keystore_mod.max_counter(tuple(e["structure"])) + 1
            e["restored"] = True
        ks._write(data)
        return len(data["keys"])


def _mark_pqln_restored(ln_dir):
    """py-pqln key files: exhaust their counters too."""
    if not os.path.isdir(ln_dir):
        return
    for node in os.listdir(ln_dir):
        kdir = os.path.join(ln_dir, node, "keys")
        if not os.path.isdir(kdir):
            continue
        for fn in os.listdir(kdir):
            p = os.path.join(kdir, fn)
            try:
                with open(p) as f:
                    st = json.load(f)
            except (OSError, ValueError):
                continue
            if isinstance(st, dict) and "next" in st:
                st["next"] = 1 << 62  # beyond every structure: stateless only
                st["restored"] = True
                keystore_mod.atomic_write_json(p, st)
