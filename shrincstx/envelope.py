"""The PQAT payload envelope (version 2) carried in an attestation's single OP_RETURN output.

    offset  size  field
    0       4     magic b"PQAT"
    4       1     version 0x02
    5       1     kind: 1 text (UTF-8), 2 document SHA-256 (32 B), 3 next vault by output index (1 B),
                        4 next vault by P2MR program (32 B), 5 raw bytes
    6       1     flags: bit 0 CHAIN = the identity continues in another output (the next vault)
    7       ...   body

At most 80 bytes by default (relayed by every node); allow_large lifts that to MAX_LARGE.

Differences from PQSB's version 0x01: the version byte is 2; kind 4 carries the 32-byte P2MR
program (the Merkle root, i.e. the witness program of the next vault's tb1z address) instead of
a P2WSH script hash; decoding is strict (body lengths per kind, UTF-8 text, no unknown flag bits).
Readers that only know v1 reject v2 by its version byte, and vice versa.

No dependency on the test framework, so readers can copy this file alone.
"""
import hashlib

MAGIC = b"PQAT"
VERSION = 2
HEADER = 7

KIND_TEXT, KIND_DOC_SHA256, KIND_NEXT_INDEX, KIND_NEXT_PROGRAM, KIND_RAW = 1, 2, 3, 4, 5
KINDS = {
    KIND_TEXT: "text",
    KIND_DOC_SHA256: "document SHA-256",
    KIND_NEXT_INDEX: "next vault by output index",
    KIND_NEXT_PROGRAM: "next vault by P2MR program",
    KIND_RAW: "raw bytes",
}
FLAG_CHAIN = 0x01
KNOWN_FLAGS = FLAG_CHAIN

MAX_DEFAULT = 80    # whole envelope; fits the classic 83-byte OP_RETURN script every node relays
MAX_LARGE = 1000    # with allow_large: Core v30+ relays larger datacarrier outputs; still one push

OP_RETURN = 0x6a


class EnvelopeError(ValueError):
    pass


def _check_body(kind, body):
    if kind not in KINDS:
        raise EnvelopeError(f"unknown PQAT kind {kind}")
    if kind in (KIND_DOC_SHA256, KIND_NEXT_PROGRAM) and len(body) != 32:
        raise EnvelopeError(f"kind {kind} ({KINDS[kind]}) needs a 32-byte body, got {len(body)}")
    if kind == KIND_NEXT_INDEX and len(body) != 1:
        raise EnvelopeError(f"kind 3 (next vault by output index) needs a 1-byte body, got {len(body)}")
    if kind == KIND_TEXT:
        if not body:
            raise EnvelopeError("kind 1 (text) needs a non-empty body")
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            raise EnvelopeError("kind 1 (text) body is not UTF-8") from None
    if kind == KIND_RAW and not body:
        raise EnvelopeError("kind 5 (raw bytes) needs a non-empty body")


def encode(kind, body, flags=0, *, allow_large=False):
    """MAGIC | 0x02 | kind | flags | body, after the same checks decode() applies."""
    body = bytes(body)
    _check_body(kind, body)
    if flags & ~KNOWN_FLAGS or not 0 <= flags <= 0xff:
        raise EnvelopeError(f"unknown PQAT flag bits {flags:#04x}")
    data = MAGIC + bytes([VERSION, kind, flags]) + body
    limit = MAX_LARGE if allow_large else MAX_DEFAULT
    if len(data) > limit:
        hint = "" if allow_large else f" (--allow-large for up to {MAX_LARGE} B; Core v30+ relays larger OP_RETURNs)"
        raise EnvelopeError(f"envelope is {len(data)} B; the limit is {limit} B, i.e. a {limit - HEADER} B body{hint}")
    return data


def decode(data):
    """Strictly parse an envelope: {"version", "kind", "kind_name", "flags", "chain", "body", "size", "large"}
    plus a kind-specific field (text / sha256 / next_index / next_program / raw). Raises EnvelopeError."""
    data = bytes(data)
    if len(data) < HEADER or data[:4] != MAGIC:
        raise EnvelopeError("not a PQAT envelope (bad magic or too short)")
    if data[4] != VERSION:
        old = " (PQSB v1 envelope, P2WSH vaults)" if data[4] == 1 else ""
        raise EnvelopeError(f"unsupported PQAT version {data[4]}{old}; this reader knows version {VERSION}")
    if len(data) > MAX_LARGE:
        raise EnvelopeError(f"envelope is {len(data)} B, over the {MAX_LARGE} B cap")
    kind, flags, body = data[5], data[6], data[HEADER:]
    _check_body(kind, body)
    if flags & ~KNOWN_FLAGS:
        raise EnvelopeError(f"unknown PQAT flag bits {flags:#04x}")
    out = {"version": VERSION, "kind": kind, "kind_name": KINDS[kind], "flags": flags,
           "chain": bool(flags & FLAG_CHAIN), "body": body, "size": len(data), "large": len(data) > MAX_DEFAULT}
    if kind == KIND_TEXT:
        out["text"] = body.decode("utf-8")
    elif kind == KIND_DOC_SHA256:
        out["sha256"] = body.hex()
    elif kind == KIND_NEXT_INDEX:
        out["next_index"] = body[0]
    elif kind == KIND_NEXT_PROGRAM:
        out["next_program"] = body.hex()
    else:
        out["raw"] = body.hex()
    return out


def describe(d):
    """One line for a decoded envelope."""
    what = {KIND_TEXT: lambda: repr(d.get("text")), KIND_DOC_SHA256: lambda: f"sha256 {d.get('sha256')}",
            KIND_NEXT_INDEX: lambda: f"next vault is output #{d.get('next_index')}",
            KIND_NEXT_PROGRAM: lambda: f"next vault program {d.get('next_program')}",
            KIND_RAW: lambda: f"0x{d.get('raw')}"}[d["kind"]]()
    chain = ", CHAIN" if d["chain"] else ""
    return f"PQAT v{d['version']} kind {d['kind']} ({d['kind_name']}{chain}): {what}"


def jsonable(d):
    """decode() output without raw bytes, for JSON records."""
    return {k: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for k, v in d.items()}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.digest()


# ---------------------------------------------------------------------------
# Finding the envelope in a transaction
# ---------------------------------------------------------------------------
def op_return_data(spk):
    """The data of `OP_RETURN <one push>`, or None if spk is not exactly that shape."""
    spk = bytes(spk)
    if len(spk) < 2 or spk[0] != OP_RETURN:
        return None
    op, i = spk[1], 2
    if 1 <= op <= 0x4b:
        n = op
    elif op == 0x4c and len(spk) >= 3:
        n, i = spk[2], 3
    elif op == 0x4d and len(spk) >= 4:
        n, i = int.from_bytes(spk[2:4], "little"), 4
    elif op == 0x4e and len(spk) >= 6:
        n, i = int.from_bytes(spk[2:6], "little"), 6
    else:
        return None
    if len(spk) != i + n:
        return None  # truncated push, or more than one push
    return spk[i:]


def op_return_outputs(tx):
    """[(index, spk bytes)] of every output starting with OP_RETURN."""
    return [(i, bytes(o.scriptPubKey)) for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey)[:1] == bytes([OP_RETURN])]


def from_tx(tx):
    """(output index, decoded envelope) of a transaction's attestation.

    Strict: exactly one OP_RETURN output, which must be the last output and a single push of a valid envelope."""
    rets = op_return_outputs(tx)
    if len(rets) != 1:
        raise EnvelopeError(f"expected exactly one OP_RETURN output, found {len(rets)}")
    idx, spk = rets[0]
    if idx != len(tx.vout) - 1:
        raise EnvelopeError(f"the OP_RETURN is output #{idx}, not the last output")
    data = op_return_data(spk)
    if data is None:
        raise EnvelopeError("the OP_RETURN output is not a single data push")
    return idx, decode(data)
