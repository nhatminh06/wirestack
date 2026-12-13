"""Compare metadata, client validation, and the actual C++ response serializer."""
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

helper = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("bench", helper)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)
actual = subprocess.check_output([sys.argv[2]])
assert actual == bench.RESPONSE
metadata = subprocess.check_output([sys.executable, str(helper), "metadata"], text=True)
assert metadata.strip() == "payload_bytes=" + str(len(actual))
assert '"${WS_BENCH_HELPER}" metadata' in helper.with_name('run.sh').read_text()

class Peer:
    def __init__(self, response):
        self.chunks = [response[:100], response[100:], b""]
    def getsockname(self): return ("127.0.0.1", 40000)
    def sendall(self, request): assert request == bench.REQUEST
    def settimeout(self, value): pass
    def recv(self, size): return self.chunks.pop(0)
    def close(self): pass

with tempfile.TemporaryDirectory() as directory:
    go = pathlib.Path(directory) / "go"
    go.touch()
    output = pathlib.Path(directory) / "records.jsonl"
    args = SimpleNamespace(ip="127.0.0.1", port=8080, go_file=str(go), output=str(output),
                           target="test", scenario="normal", iteration=1)
    with patch.object(bench.socket, "create_connection", return_value=Peer(actual)):
        bench.client(args)
    record = json.loads(output.read_text())
    assert record['bytes'] == len(actual) and record['success']
    with patch.object(bench.socket, "create_connection", return_value=Peer(actual + b"x")):
        try:
            bench.client(args)
        except ValueError:
            pass
        else:
            raise AssertionError("client accepted incorrect response bytes")
    assert len(output.read_text().splitlines()) == 1
print("benchmark metadata and response bytes agree:", len(actual))
