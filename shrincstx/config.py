"""Settings, from environment variables or a settings file (environment wins).

Two modes:
  dev  a repository checkout (`./stx`): files live in the repository (keys/, locks/, ln/, psbts/),
       settings come from .env at the repository root, and the node is one you run yourself.
  app  the installed wallet (a frozen binary, or SHRINCSNET_HOME set): files live in the app home,
       $XDG_DATA_HOME/shrincs-wallet by default, settings come from config.env there, and the app runs
       its own pruned node with the bitcoind bundled next to the executable.
"""
import os
import sys
from dataclasses import dataclass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_NAME = "shrincs-wallet"

NETWORK = "signet"
HRP = "tb"
BLOCK_SECONDS = 150

# The SHRINCSnet signet parameters (consensus-critical); the bundle's bitcoin.conf has the same.
SIGNET_PARAMS = {
    "signetchallenge": "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae",
    "signetblocktime": "150",
    "testactivationheight": "p2mr@1",
    "addnode": "shrincsnet.com:38333",
}


def frozen():
    return bool(getattr(sys, "frozen", False))


def app_home():
    """The app home folder in app mode, else None (dev mode)."""
    home = os.environ.get("SHRINCSNET_HOME")
    if home:
        return os.path.abspath(os.path.expanduser(home))
    if frozen():
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
        return os.path.join(base, APP_NAME)
    return None


def is_app():
    return app_home() is not None


def data_root():
    """Where keys/, locks/, ln/ and psbts/ live: the app home, or the repository."""
    return app_home() or ROOT


def install_dir():
    """Folder of the installed executable (app bundle), or the repository in a checkout."""
    return os.path.dirname(os.path.abspath(sys.executable)) if frozen() else ROOT


def bundled_bin_dir():
    """bitcoind/bin shipped next to the executable, if any."""
    d = os.path.join(install_dir(), "bitcoind", "bin")
    return d if os.path.isdir(d) else None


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


def settings_file():
    home = app_home()
    return os.path.join(home, "config.env") if home else os.path.join(ROOT, ".env")


def save_setting(name, value):
    """Set NAME=value in the settings file (app: config.env), keeping every other line."""
    path = settings_file()
    lines, done = [], False
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if line.split("=", 1)[0].strip() == name:
                    if not done:
                        lines.append(f"{name}={value}\n")
                    done = True
                else:
                    lines.append(line if line.endswith("\n") else line + "\n")
    if not done:
        lines.append(f"{name}={value}\n")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.writelines(lines)
    os.replace(tmp, path)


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
    app: bool = False
    home: str | None = None       # app home (app mode)
    managed_node: bool = False    # the app runs its own pruned bitcoind (app mode)
    rpcport: int | None = None
    p2pport: int | None = None
    use_explorer: bool = True     # find coins with the explorer too (dev); app mode: the node alone

    def tx_url(self, txid):
        return f"{self.explorer}/tx/{txid}"

    def address_url(self, address):
        return f"{self.explorer}/address/{address}"

    def setting(self, name, default=None):
        """Any other SHRINCSNET_* value from the environment or the settings file."""
        return _env().get(name, default) or default


def _env():
    env = _load_dotenv(settings_file())
    env.update({k: v for k, v in os.environ.items() if k.startswith("SHRINCSNET_")})
    return env


# The managed node's ports: not the signet defaults (38332/38333), so it can run beside another node.
APP_RPCPORT = 38532
APP_P2PPORT = 38533


def _flag(v, default):
    if v in (None, ""):
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def load():
    env = _env()
    home = app_home()
    base = home or ROOT

    def get(name, default=None):
        v = env.get(name)
        return v if v not in (None, "") else default

    def path(name, default):
        p = get(name, default)
        return p if p is None or os.path.isabs(p) else os.path.join(base, p)

    keys_dir = path("SHRINCSNET_KEYS_DIR", "keys")
    locks_dir = path("SHRINCSNET_LOCKS_DIR", "locks")
    common = dict(
        wallet=get("SHRINCSNET_WALLET", "shrincsnet-funder"),
        p2mr_wallet=get("SHRINCSNET_P2MR_WALLET", "wallet"),
        keys_dir=keys_dir,
        locks_dir=locks_dir,
        esplora=get("SHRINCSNET_ESPLORA", "https://mempool.shrincsnet.com/api").rstrip("/"),
        explorer=get("SHRINCSNET_EXPLORER", "https://mempool.shrincsnet.com").rstrip("/"),
        faucet=get("SHRINCSNET_FAUCET", "https://faucet.shrincsnet.com").rstrip("/"),
        broadcast=get("SHRINCSNET_BROADCAST", "node"),
    )

    if home:
        managed = _flag(get("SHRINCSNET_MANAGED_NODE"), True)
        datadir = path("SHRINCSNET_DATADIR", "bitcoin") if managed else path("SHRINCSNET_DATADIR", None)
        conf_default = os.path.join(datadir, "bitcoin.conf") if managed and datadir else None
        bin_dir = path("SHRINCSNET_BIN", None) or bundled_bin_dir() or _repo_bin_dir()
        return Config(
            bin_dir=bin_dir, datadir=datadir, conf=path("SHRINCSNET_CONF", conf_default),
            keystore=path("SHRINCSNET_KEYSTORE", os.path.join(keys_dir, "keystore.json")),
            app=True, home=home, managed_node=managed,
            rpcport=int(get("SHRINCSNET_RPCPORT", APP_RPCPORT if managed else 38332)),
            p2pport=int(get("SHRINCSNET_P2PPORT", APP_P2PPORT if managed else 38333)),
            use_explorer=_flag(get("SHRINCSNET_USE_EXPLORER"), False),
            **common)

    bin_dir = path("SHRINCSNET_BIN", _repo_bin_dir())
    conf_default = os.path.join(os.path.dirname(bin_dir), "bitcoin.conf")
    return Config(
        bin_dir=bin_dir,
        datadir=path("SHRINCSNET_DATADIR", None),
        conf=path("SHRINCSNET_CONF", conf_default if os.path.exists(conf_default) else None),
        keystore=path("SHRINCSNET_KEYSTORE", os.path.join(keys_dir, "shrincs-keystore.json")),
        use_explorer=_flag(get("SHRINCSNET_USE_EXPLORER"), True),
        **common,
    )


def _repo_bin_dir():
    # Newest bundle first: 52785a9 adds HashCover (leaf 0xc0, OP_CHECKSHRINCS*), active from height 1850.
    bundles = [os.path.join(ROOT, f"shrincsnet-bitcoin-{c}-x86_64-linux-gnu", "bin") for c in ("52785a9", "d8b7845")]
    return next((b for b in bundles if os.path.isdir(b)), bundles[0])
