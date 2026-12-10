"""SHRINCSnet faucet client: GET a challenge, solve its proof of work, POST the claim."""
import hashlib
import itertools
import json
import urllib.error
import urllib.request

from .esplora import USER_AGENT


class FaucetError(RuntimeError):
    pass


def _http(url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            text = json.loads(text).get("error", text)
        except (json.JSONDecodeError, AttributeError):
            pass
        raise FaucetError(f"HTTP {e.code}: {text}") from None


def solve(challenge, bits):
    """Smallest decimal nonce with sha256("<challenge>:<nonce>") having `bits` leading zero bits."""
    for n in itertools.count():
        h = int.from_bytes(hashlib.sha256(f"{challenge}:{n}".encode()).digest(), "big")
        if h >> (256 - bits) == 0:
            return str(n)


def info(cfg):
    return _http(f"{cfg.faucet}/api/info")


def claim(cfg, address, sats=None):
    ch = _http(f"{cfg.faucet}/api/challenge")
    nonce = solve(ch["challenge"], int(ch["bits"]))
    body = {"address": address, "challenge": ch["challenge"], "nonce": nonce}
    if sats is not None:
        body["sats"] = int(sats)
    res = _http(f"{cfg.faucet}/api/claim", body)
    if "txid" not in res:
        raise FaucetError(res.get("error", str(res)))
    return {"txid": res["txid"], "bits": ch["bits"], "nonce": nonce}
