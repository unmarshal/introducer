"""Exercise the documented one-command launcher, using disposable dev state."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import urllib.error
import urllib.request

root = Path(__file__).resolve().parents[2]
base = root / "app/test-results"
base.mkdir(exist_ok=True)
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
with tempfile.TemporaryDirectory(prefix="demo-", dir=base) as state:
    env = {**os.environ, "INTRODUCER_STATE": state, "INTRODUCER_PORT": str(port)}
    env.pop("INTRODUCER_FAILPOINT", None)
    process = subprocess.Popen(["bash", "app/demo.sh"], cwd=root, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        output = []
        for line in process.stdout:
            output.append(line)
            if "Local demo:" in line:
                break
        assert any("Trusted manifest fingerprint:" in line for line in output), "".join(output)
        assert any("Local demo:" in line for line in output), "".join(output)
        url = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(url) as response:
            assert response.status == 200
            assert b"local enrollment" in response.read()
        with urllib.request.urlopen(url + "/api/history") as response:
            snapshot = json.load(response)
        assert len(json.loads(snapshot["history"])) == 1  # exactly one recovered demo mint
        assert len(json.loads((Path(state) / "operator/local-demo.json").read_text())["codes"]) == 3
        try:
            urllib.request.urlopen(url + "/test.html")
            raise AssertionError("test-only API shipped in normal build")
        except urllib.error.HTTPError as error:
            assert error.code == 404
        for bundle in (root / "app/dist/assets").glob("*.js"):
            assert b"window.testApi" not in bundle.read_bytes()
        print("PASS demo launcher: one command builds/starts localhost, three dev cards, signed Mint, no test-only page")
    finally:
        process.terminate()
        process.wait(timeout=10)
