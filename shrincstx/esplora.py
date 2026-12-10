"""Read-only lookups and broadcast through the SHRINCSnet explorer's Esplora API."""
import json
import urllib.error
import urllib.request

USER_AGENT = "shrincstx/0.1"


class EsploraError(RuntimeError):
    pass


class Esplora:
    def __init__(self, cfg):
        self.base = cfg.esplora

    def _req(self, path, data=None, content_type="text/plain", timeout=15):
        req = urllib.request.Request(self.base + path, data=data, headers={"User-Agent": USER_AGENT})
        if data is not None:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            raise EsploraError(f"{path}: HTTP {e.code}: {e.read().decode(errors='replace').strip()}") from None
        except urllib.error.URLError as e:
            raise EsploraError(f"{path}: {e.reason}") from None
        except OSError as e:  # timeouts, resets
            raise EsploraError(f"{path}: {e}") from None

    def get_json(self, path):
        return json.loads(self._req(path))

    def utxos(self, address):
        """[{txid, vout, value, status: {confirmed, block_height}}] for an address, mempool included."""
        return self.get_json(f"/address/{address}/utxo")

    def tx(self, txid):
        return self.get_json(f"/tx/{txid}")

    def tx_hex(self, txid):
        return self._req(f"/tx/{txid}/hex").strip()

    def tip_height(self):
        return int(self._req("/blocks/tip/height"))

    def broadcast(self, tx_hex):
        return self._req("/tx", data=tx_hex.encode()).strip()
