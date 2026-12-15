"""Settings, from environment variables or a .env file at the repository root (environment wins)."""
import os
from dataclasses import dataclass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NETWORK = "signet"
HRP = "tb"
BLOCK_SECONDS = 150


def _load_dotenv(path):
    values = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip().strip('"').strip("'")
    return values


@dataclass
class Config:
    bin_dir: str
    datadir: str | None
    conf: str | None
    wallet: str
    p2mr_wallet: str
    keystore: str
    locks_dir: str
    keys_dir: str
    esplora: str
    explorer: str
    faucet: str
    broadcast: str  # "node" or "esplora"

    def tx_url(self, txid):
        return f"{self.explorer}/tx/{txid}"

    def address_url(self, address):
        return f"{self.explorer}/address/{address}"


def load():
    env = _load_dotenv(os.path.join(ROOT, ".env"))
    env.update({k: v for k, v in os.environ.items() if k.startswith("SHRINCSNET_")})

    def get(name, default=None):
        v = env.get(name)
        return v if v not in (None, "") else default

    def path(name, default):
        p = get(name, default)
        return p if p is None or os.path.isabs(p) else os.path.join(ROOT, p)

    # Newest bundle first: 52785a9 adds HashCover (leaf 0xc0, OP_CHECKSHRINCS*), active from height 1850.
    bundles = [os.path.join(ROOT, f"shrincsnet-bitcoin-{c}-x86_64-linux-gnu", "bin") for c in ("52785a9", "d8b7845")]
    bin_dir = path("SHRINCSNET_BIN", next((b for b in bundles if os.path.isdir(b)), bundles[0]))
    conf_default = os.path.join(os.path.dirname(bin_dir), "bitcoin.conf")
    keys_dir = path("SHRINCSNET_KEYS_DIR", "keys")
    return Config(
        bin_dir=bin_dir,
        datadir=path("SHRINCSNET_DATADIR", None),
        conf=path("SHRINCSNET_CONF", conf_default if os.path.exists(conf_default) else None),
        wallet=get("SHRINCSNET_WALLET", "shrincsnet-funder"),
        p2mr_wallet=get("SHRINCSNET_P2MR_WALLET", "wallet"),
        keystore=path("SHRINCSNET_KEYSTORE", os.path.join(keys_dir, "shrincs-keystore.json")),
        locks_dir=path("SHRINCSNET_LOCKS_DIR", "locks"),
        keys_dir=keys_dir,
        esplora=get("SHRINCSNET_ESPLORA", "https://mempool.shrincsnet.com/api").rstrip("/"),
        explorer=get("SHRINCSNET_EXPLORER", "https://mempool.shrincsnet.com").rstrip("/"),
        faucet=get("SHRINCSNET_FAUCET", "https://faucet.shrincsnet.com").rstrip("/"),
        broadcast=get("SHRINCSNET_BROADCAST", "node"),
    )
