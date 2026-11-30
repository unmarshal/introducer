"""Independent standard-library HKDF check; no JavaScript crypto dependencies."""
import hashlib
import hmac
import json
from pathlib import Path

vectors = json.loads(Path(__file__).with_name("vectors.json").read_text())
salt = hashlib.sha256(b"introducer/hkdf/v1").digest()
assert salt.hex() == vectors["saltHex"]
for vector in vectors["identities"]:
    info = json.dumps([vector["deployment"], "membership", 1],
                      separators=(",", ":")).encode()
    assert info.hex() == vector["infoHex"]
    prk = hmac.digest(salt, bytes.fromhex(vector["entropyHex"]), "sha256")
    key = hmac.digest(prk, info + b"\x01", "sha256")
    assert key.hex() == vector["keyHex"]
print(f"PASS Python: independent RFC 5869 extract/expand for {len(vectors['identities'])} vectors")
