"""24-word recovery phrase (BIP39 English) and the keys derived from it.

    words  = BIP39(256-bit entropy)                         24 words, the last carries a checksum
    master = PBKDF2-HMAC-SHA512(words, "mnemonic" + passphrase, 2048)     the BIP39 seed (64 bytes)
    key    = HMAC-SHA512(master, "shrincs-wallet/v1/" + path)[:48]        a SHRINCS key seed

Only the default P2MR wallet derives its keys from the words, one main and one backup key per
generation (wallet/<gen>/main, wallet/<gen>/backup; a hybrid key's P-521 and secp256k1 parts use the
sub-paths /p521 and /secp256k1). Restoring re-derives those generations and finds their coins.

Lock keys, named wallets and Lightning node seeds come from fresh randomness instead. They could not be
rebuilt from the words anyway (a lock needs its scripts, a channel its state), and a key derived again
after a restore would sign with one-time counters its first life may already have used. Back them up
with the app's encrypted export.
"""
import hashlib
import hmac
import os
import unicodedata

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
PATH_PREFIX = b"shrincs-wallet/v1/"
WORDS = 24


class SeedError(ValueError):
    pass


_WORDLIST = None


def wordlist():
    global _WORDLIST
    if _WORDLIST is None:
        with open(os.path.join(DATA, "bip39_english.txt")) as f:
            _WORDLIST = [w.strip() for w in f if w.strip()]
        if len(_WORDLIST) != 2048:
            raise SeedError("the BIP39 wordlist is damaged")
    return _WORDLIST


def entropy_to_mnemonic(entropy):
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise SeedError("entropy must be 16..32 bytes in steps of 4")
    bits = len(entropy) * 8
    cs = bits // 32
    n = int.from_bytes(entropy, "big") << cs | hashlib.sha256(entropy).digest()[0] >> (8 - cs)
    total = bits + cs
    wl = wordlist()
    return " ".join(wl[(n >> (total - 11 * (i + 1))) & 0x7ff] for i in range(total // 11))


def new_mnemonic():
    return entropy_to_mnemonic(os.urandom(32))


def normalize(mnemonic):
    return " ".join(unicodedata.normalize("NFKD", mnemonic).lower().split())


def complete(prefix):
    """Words starting with prefix (every BIP39 word is fixed by its first 4 letters)."""
    prefix = prefix.strip().lower()
    return [w for w in wordlist() if w.startswith(prefix)] if prefix else []


def mnemonic_to_entropy(mnemonic):
    """Check the words and their checksum; returns the entropy. Raises SeedError saying what is wrong."""
    words = normalize(mnemonic).split()
    if len(words) not in (12, 15, 18, 21, 24):
        raise SeedError(f"{len(words)} words; a recovery phrase has 24 (or 12, 15, 18, 21)")
    index = {w: i for i, w in enumerate(wordlist())}
    n = 0
    for pos, w in enumerate(words, 1):
        if w not in index:
            near = ", ".join(complete(w[:3])[:5])
            raise SeedError(f"word {pos} ({w!r}) is not in the BIP39 list" + (f"; did you mean {near}?" if near else ""))
        n = n << 11 | index[w]
    total = len(words) * 11
    cs = total // 33
    entropy = (n >> cs).to_bytes((total - cs) // 8, "big")
    if n & ((1 << cs) - 1) != hashlib.sha256(entropy).digest()[0] >> (8 - cs):
        raise SeedError("the checksum does not match: a word is wrong or out of order")
    return entropy


def check(mnemonic):
    mnemonic_to_entropy(mnemonic)
    return normalize(mnemonic)


def master_seed(mnemonic, passphrase=""):
    """The BIP39 seed: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" + passphrase (NFKD)."""
    m = unicodedata.normalize("NFKD", normalize(mnemonic)).encode()
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)


def derive(master, path, size=48):
    """Key material for a derivation path, e.g. "wallet/1/main" (48 bytes: a SHRINCS key seed)."""
    if size > 64:
        raise SeedError("at most 64 bytes per path")
    return hmac.new(master, PATH_PREFIX + path.encode(), hashlib.sha512).digest()[:size]


def wallet_path(generation, role):
    """Derivation path of the default wallet's key: role "main" or "backup"."""
    if role not in ("main", "backup"):
        raise SeedError(f"unknown wallet key role {role!r}")
    return f"wallet/{int(generation)}/{role}"
