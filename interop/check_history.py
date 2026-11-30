"""Independent Python JSON/SHA-256 check of frozen public-history bytes."""
import hashlib
import json
from pathlib import Path

v = json.loads(Path(__file__).with_name("history-vectors.json").read_text())


def canonical(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


manifest = canonical(v["manifest"])
assert manifest.hex() == v["manifestHex"]
assert digest(manifest) == v["fingerprint"]
genesis = digest(canonical(["introducer-genesis-v1", v["fingerprint"]]))
assert genesis == v["genesis"]
for snapshot in v["snapshots"].values():
    previous = genesis
    for index, entry in enumerate(snapshot["entries"], 1):
        assert entry[4] == str(index)
        assert entry[5] == previous
        previous = digest(canonical(entry))
    payload = snapshot["checkpoint"][0]
    assert payload[4] == str(len(snapshot["entries"]))
    assert payload[5] == previous
payload = canonical(v["snapshots"]["two"]["checkpoint"][0])
assert payload.hex() == v["payloadHex"]
assert digest(payload) == v["checkpointId"]
assert [digest(canonical(e)) for e in v["snapshots"]["recovery"]["entries"]] == v["entryHashes"]
print("PASS Python: independent canonical manifest/payload bytes, genesis, entry chains and checkpoint ID")
