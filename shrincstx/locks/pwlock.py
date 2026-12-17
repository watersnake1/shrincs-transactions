"""pwlock: coins locked to a password (SHA-256 preimage) in a P2MR output, with SHRINCS signatures.

    stx pwlock new NAME [--type sig|bare] (--password-file F | --password P | --random)
                        [--owner-key KEY_ID] [--recovery-blocks N]
    stx pwlock spend NAME [--password-file F | --password P | --use-stored] [--to ADDR[:SATS]]...
                          [--fee-rate R | --fee SATS] [--outpoint TXID:N] [--op-return-text T | --op-return-hex H]
    stx pwlock recover NAME [--to ADDR[:SATS]]... [--fee-rate R | --fee SATS] [--outpoint TXID:N]
    stx pwlock show NAME

Leaf A, signed lock (default): the password and the owner's SHRINCS key.
    OP_SHA256 <SHA256(pw)> OP_EQUALVERIFY <owner_pk> OP_CHECKSIG        witness: <sig> <pw> <script> <cb>
Leaf A, bare lock: the password alone, for public bounties.
    OP_SHA256 <SHA256(pw)> OP_EQUAL                                      witness: <pw> <script> <cb>
Leaf B, both: the owner takes the coin back once it is N blocks deep.
    <N> OP_CHECKSEQUENCEVERIFY OP_DROP <owner_pk> OP_CHECKSIG             witness: <sig> <script> <cb>

The address commits to SHA256(pw), so anyone can test guesses offline against it with no deadline:
only a high-entropy secret is safe (--random makes 32 random bytes and keeps them in the keystore).
"""
import getpass
import hashlib
import os
import secrets

from test_framework.script import OP_CHECKSIG, OP_EQUAL, OP_EQUALVERIFY, OP_SHA256, CScript

from . import common
from .common import LockError

LOCK_TYPE = "pwlock"
VARIANTS = ("sig", "bare")
# Was 80 B on P2WSH (standard relay of witness items); tapscript has no such per-item
# policy, so keep the consensus push limit of a classic script element.
MAX_PASSWORD = 520
MIN_SAFE_PASSWORD = 16
RELAY_DATA = 80  # OP_RETURN data bytes that every relaying node takes

FRONT_RUN_WARNING = ("a bare lock needs only the password: whoever sees this spend in the mempool learns the password "
                     "and can send a competing spend with a higher fee to an address of their own. "
                     "Use it for public bounties only.")


def _secret_name(name):
    return f"pwlock/{name}"


def check_password(pw):
    if not pw:
        raise LockError("empty password")
    if len(pw) > MAX_PASSWORD:
        raise LockError(f"the password is {len(pw)} bytes; at most {MAX_PASSWORD}")


def read_password_file(path):
    """The file's bytes, one trailing newline dropped (as the PQSB tool does)."""
    with open(path, "rb") as f:
        pw = f.read()
    if pw.endswith(b"\r\n"):
        return pw[:-2]
    if pw.endswith(b"\n"):
        return pw[:-1]
    return pw


def prompt_password(confirm=False):
    pw = getpass.getpass("password: ").encode()
    if confirm and getpass.getpass("password again: ").encode() != pw:
        raise LockError("the two entries differ")
    return pw


def leaf_a_script(variant, digest, owner_pk):
    if variant == "bare":
        return CScript([OP_SHA256, digest, OP_EQUAL])
    return CScript([OP_SHA256, digest, OP_EQUALVERIFY, owner_pk, OP_CHECKSIG])


def _load(ctx, name):
    lock = common.Lock.load(ctx.cfg, name)
    if lock.type != LOCK_TYPE:
        raise LockError(f"{lock.name} is a {lock.type} lock, not a {LOCK_TYPE}")
    p = lock.data["params"]
    owner_pk = bytes.fromhex(lock.data["keys"]["owner"]["pubkey"])
    # The lock file is public data: make sure its hash and key really give leaf A.
    expect = leaf_a_script(p["variant"], bytes.fromhex(p["password_sha256"]), owner_pk)
    if bytes(expect).hex() != lock.data["leaves"]["A"]["script"]:
        raise LockError(f"{lock.path}: password hash and owner key do not give leaf A's script")
    return lock


def _earlier_spends(lock):
    return [s["txid"] for s in lock.data["spends"] if s.get("broadcast") and s.get("leaf") == "A"]


# ---------------------------------------------------------------------------
# Commands (usable without argparse)
# ---------------------------------------------------------------------------
def new(ctx, name, variant="sig", password=None, *, random=False, owner_key=None,
        recovery_blocks=common.DEFAULT_RECOVERY_BLOCKS, recovery="owner", recovery_pubkey=None):
    """Create the lock file. password: bytes, or None with random=True (32 random bytes kept in the keystore).
    recovery: who signs leaf B after recovery_blocks: "owner" (default), "key" (a separate new key) or
    "external" (recovery_pubkey, an outside key)."""
    if recovery not in ("owner", "key", "external"):
        raise LockError("recovery: owner, key or external")
    if variant not in VARIANTS:
        raise LockError(f"--type must be one of {', '.join(VARIANTS)}")
    if random == (password is not None):
        raise LockError("give either a password or random=True")
    path = common.Lock.path_for(ctx.cfg, name)
    if os.path.exists(path):
        raise LockError(f"lock file exists: {path}")
    lock_name = os.path.splitext(os.path.basename(path))[0]
    ks = ctx.keystore
    secret = _secret_name(lock_name) if random else None
    if secret and ks.get_secret(secret) is not None:
        raise LockError(f"keystore {ks.path} already holds secret {secret!r}; not overwriting it")

    warnings = []
    pw = secrets.token_bytes(32) if random else password
    check_password(pw)
    if len(pw) < MIN_SAFE_PASSWORD:
        warnings.append(f"a {len(pw)}-byte password can be guessed offline against the address, forever; "
                        f"--random makes 32 random bytes")
    digest = hashlib.sha256(pw).digest()

    owner = owner_key or f"{lock_name}-owner"
    reused = ks.has(owner)
    owner_pk = common.ensure_key(ks, owner)

    # Two leaves: A is the password path; B lets the owner reclaim an unclaimed coin after
    # `recovery_blocks`. B is also needed because a one-leaf P2MR tree is anyone-can-spend.
    leaf_a = leaf_a_script(variant, digest, owner_pk)
    rec_pk, rec_record = common.recovery_key(ks, lock_name, recovery, own_pk=owner_pk, pubkey=recovery_pubkey)
    leaf_b = common.recovery_leaf(recovery_blocks, [rec_pk, OP_CHECKSIG])
    role_a = "password + owner signature" if variant == "sig" else "password only (bare: front-runnable)"
    who = {"owner": "owner", "key": "recovery key", "external": "outside key"}[recovery]
    role_b = f"{who} signature after {recovery_blocks} blocks (CSV)"

    if secret:
        ks.put_secret(secret, pw.hex())  # before the lock file, so a lock never exists without its secret
    lock = common.Lock.create(
        ctx.cfg, name, LOCK_TYPE, [("A", leaf_a, role_a), ("B", leaf_b, role_b)],
        keys={"owner": common.key_record(ks, owner), **({"recovery": rec_record} if rec_record else {})},
        params={"variant": variant, "password_sha256": digest.hex(), "password_secret": secret,
                "recovery": recovery},
        recovery_blocks=recovery_blocks,
    )

    if variant == "bare":
        warnings.append(FRONT_RUN_WARNING)
    pw_hint = "--use-stored" if secret else "--password-file F"
    result = {
        "title": f"new {'signed' if variant == 'sig' else 'bare'} password lock {lock.name}",
        "lock_file": lock.path,
        "address": lock.address,
        "variant": variant,
        "password_sha256": digest.hex(),
        "password": (f"32 random bytes, in keystore {ks.path} as secret {secret!r}" if secret
                     else f"{len(pw)} bytes, not stored anywhere: keep it"),
        "owner_key": f"{owner} ({'existing' if reused else 'new'}) in {ks.path}",
        "recovery_blocks": recovery_blocks,
        "leaves": {n: f"{v['role']}: {v['asm']}" for n, v in lock.data["leaves"].items()},
        "links": {"lock_address": ctx.cfg.address_url(lock.address)},
        "next": [f"stx fund {lock.name} --sats N",
                 f"stx pwlock spend {lock.name} {pw_hint} [--to ADDR[:SATS]]",
                 f"stx pwlock recover {lock.name}  (after {recovery_blocks} confirmations)"],
        "warnings": warnings,
    }
    if secret:
        result["warnings"].append(f"back up {ks.path}: it holds the only copy of the random password"
                                  + (" and the owner key" if variant == "sig" else ""))
    return result


def stored_password(ctx, lock):
    secret = lock.data["params"].get("password_secret")
    if not secret:
        raise LockError(f"{lock.name} has no stored password (it was not made with --random)")
    value = ctx.keystore.get_secret(secret)
    if value is None:
        raise LockError(f"secret {secret!r} is not in keystore {ctx.keystore.path}")
    return bytes.fromhex(value)


def spend(ctx, name, password=None, *, use_stored=False, to=(), fee_rate=1.0, fee=None, outpoint=None,
          op_return=None):
    """Spend through leaf A. password: bytes, or None with use_stored=True. op_return: bytes or None."""
    lock = _load(ctx, name)
    p = lock.data["params"]
    pw = stored_password(ctx, lock) if use_stored else password
    if pw is None:
        raise LockError("no password given")
    # Check the preimage before touching the node or the keystore (no counter wasted on a typo).
    if hashlib.sha256(pw).hexdigest() != p["password_sha256"]:
        raise LockError("wrong password: its SHA-256 is not the lock's")
    check_password(pw)

    variant = p["variant"]
    warnings = []
    earlier = _earlier_spends(lock)
    if earlier:
        warnings.append(f"this lock was spent before ({', '.join(earlier)}): its password is public"
                        + (", so anyone can take this coin" if variant == "bare" else ""))
    trailing = []
    if op_return is not None:
        trailing.append(common.op_return_output(op_return))
        if len(op_return) > RELAY_DATA:
            warnings.append(f"OP_RETURN data is {len(op_return)} B; nodes with older relay policy take at most "
                            f"{RELAY_DATA}")
        if variant == "bare":
            warnings.append("the OP_RETURN data is NOT signed: a bare lock signs nothing, so anyone who sees "
                            "this transaction can replace the data or any output")
    if variant == "bare":
        warnings.append(FRONT_RUN_WARNING)

    # Witness stack bottom first: [sig, pw] (sig) or [pw] (bare), so pw is on top for OP_SHA256
    # and, for the signed lock, the signature is left for <owner_pk> OP_CHECKSIG.
    result = common.spend_single(
        ctx, lock, leaf_name="A", signer_key_id=lock.key_id("owner") if variant == "sig" else None,
        extra_items=[pw], payments=common.parse_to(ctx, to), trailing=trailing, sequence=common.SEQUENCE_RBF,
        fee_rate=fee_rate, fee=fee, outpoint=outpoint,
        title=f"pwlock {lock.name}: spend with the password ({variant})",
        extra={"password_bytes": len(pw)}, warnings=warnings,
    )
    if ctx.dry_run:
        result["warnings"].append("the transaction hex contains the password: anyone who sees it can use it")
    else:
        again = (", and do not fund this address again: anyone can take the coin" if variant == "bare"
                 else "; coins sent here again are guarded by the owner key alone")
        result["warnings"].append("the password is now public (it is in this transaction's witness): never reuse it"
                                  + again)
    return result


def recover(ctx, name, *, to=(), fee_rate=1.0, fee=None, outpoint=None):
    """Spend through leaf B: the owner's (or recovery key's) signature, once the coin is `recovery_blocks` deep."""
    lock = _load(ctx, name)
    signer = common.recovery_signer(lock, "owner")
    utxo = common.find_utxo(ctx, lock, outpoint, min_confirmations=lock.data["recovery_blocks"])
    common.recovery_check(lock, utxo)
    csv = lock.data["recovery_blocks"]
    return common.spend_single(
        ctx, lock, leaf_name="B", signer_key_id=signer, extra_items=[],
        payments=common.parse_to(ctx, to), sequence=csv,  # BIP 68: nSequence >= the script's CSV value
        fee_rate=fee_rate, fee=fee, utxo=utxo,
        title=f"pwlock {lock.name}: {'owner' if signer == lock.key_id('owner') else 'recovery key'} "
              f"recovery after {csv} blocks",
    )


def show(ctx, name):
    lock = _load(ctx, name)
    p = lock.data["params"]
    head = {"title": f"pwlock {lock.name}", "variant": p["variant"], "password_sha256": p["password_sha256"]}
    if p.get("password_secret"):
        have = ctx.keystore.get_secret(p["password_secret"]) is not None
        head["password_secret"] = f"{p['password_secret']} ({'in' if have else 'MISSING from'} {ctx.keystore.path})"
    result = {**head, **{k: v for k, v in common.status(ctx, lock).items() if k != "title"}}
    earlier = _earlier_spends(lock)
    if earlier:
        result["warnings"] = [f"spent through leaf A by {', '.join(earlier)}: the password is public"]
    return result


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def _password_arg(a):
    if a.password_file:
        return read_password_file(a.password_file)
    if a.password is not None:
        return a.password.encode()
    return None


def _cmd_new(ctx, a):
    pw = None if a.random else _password_arg(a)
    if pw is None and not a.random:
        pw = prompt_password(confirm=True)
    rpk = None
    if getattr(a, "recovery_pubkey", None):
        from .multisig import parse_pubkey
        rpk = parse_pubkey(a.recovery_pubkey)[1]
    result = new(ctx, a.name, a.type, pw, random=a.random, owner_key=a.owner_key, recovery_blocks=a.recovery_blocks,
                 recovery=getattr(a, "recovery", "owner"), recovery_pubkey=rpk)
    if a.password is not None:
        result["warnings"].insert(0, "--password is visible in shell history and the process list; "
                                     "prefer --password-file or --random")
    return result


def _op_return(a):
    if a.op_return_hex is not None:
        return bytes.fromhex(a.op_return_hex)
    if a.op_return_text is not None:
        return a.op_return_text.encode()
    return None


def _cmd_spend(ctx, a):
    pw = _password_arg(a)
    use_stored = a.use_stored
    if pw is None and not use_stored:
        lock = _load(ctx, a.name)
        if lock.data["params"].get("password_secret"):
            use_stored = True
        else:
            pw = prompt_password()
    result = spend(ctx, a.name, pw, use_stored=use_stored, to=a.to, fee_rate=a.fee_rate, fee=a.fee,
                   outpoint=a.outpoint, op_return=_op_return(a))
    if a.password is not None:
        result["warnings"].insert(0, "--password is visible in shell history and the process list")
    return result


def _cmd_recover(ctx, a):
    return recover(ctx, a.name, to=a.to, fee_rate=a.fee_rate, fee=a.fee, outpoint=a.outpoint)


def _spend_flags(s):
    s.add_argument("--to", action="append", default=[], metavar="ADDR[:SATS]",
                   help="repeat for several; one bare ADDR takes the remainder (default: the P2MR wallet)")
    f = s.add_mutually_exclusive_group()
    f.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    f.add_argument("--fee", type=int, help="absolute fee in sats")
    s.add_argument("--outpoint", metavar="TXID:N", help="the coin to spend (default: the largest at the address)")


def register(sub):
    p = sub.add_parser("pwlock", help="coins locked to a password (signed or bare), with owner recovery",
                       description=__doc__.split("\n\n")[0])
    psub = p.add_subparsers(dest="pwlock_cmd", required=True)

    n = psub.add_parser("new", help="make a lock file and print the address to fund")
    n.add_argument("name")
    n.add_argument("--type", choices=VARIANTS, default="sig",
                   help="sig (default): password and owner key; bare: password only, for public bounties")
    g = n.add_mutually_exclusive_group()
    g.add_argument("--password-file", help="read the password from this file (one trailing newline dropped)")
    g.add_argument("--password", help="the password itself (visible in shell history)")
    g.add_argument("--random", action="store_true", help="32 random bytes, kept in the keystore as a secret")
    n.add_argument("--owner-key", metavar="KEY_ID", help="keystore key for signing and recovery (default NAME-owner)")
    n.add_argument("--recovery-blocks", type=int, default=common.DEFAULT_RECOVERY_BLOCKS,
                   help=f"leaf B's CSV delay (default {common.DEFAULT_RECOVERY_BLOCKS})")
    n.add_argument("--recovery", choices=["owner", "key", "external"], default="owner",
                   help="who signs leaf B: the owner key (default), a separate new key, or an outside key")
    n.add_argument("--recovery-pubkey", metavar="PUBHEX|PUBFILE.json", help="with --recovery external")
    n.set_defaults(func=_cmd_new)

    s = psub.add_parser("spend", help="spend with the password (leaf A); default: the stored or a typed password")
    s.add_argument("name")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--password-file", help="read the password from this file (one trailing newline dropped)")
    g.add_argument("--password", help="the password itself (visible in shell history)")
    g.add_argument("--use-stored", action="store_true", help="the --random secret from the keystore")
    _spend_flags(s)
    o = s.add_mutually_exclusive_group()
    o.add_argument("--op-return-text", help="add an OP_RETURN output with this UTF-8 text")
    o.add_argument("--op-return-hex", help="add an OP_RETURN output with these bytes")
    s.set_defaults(func=_cmd_spend)

    r = psub.add_parser("recover", help="owner takes the coin back after --recovery-blocks (leaf B)")
    r.add_argument("name")
    _spend_flags(r)
    r.set_defaults(func=_cmd_recover)

    sh = psub.add_parser("show", help="the lock's scripts, password hash, coins and spends")
    sh.add_argument("name")
    sh.set_defaults(func=lambda ctx, a: show(ctx, a.name))
