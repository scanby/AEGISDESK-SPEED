"""Smoke test del servidor WebRTC web: assets + señalización HTTP."""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "aegis.exe")
BASE = "http://127.0.0.1:8081"


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=5) as response:
        return response.read().decode("utf-8")


def post(path, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        BASE + path, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read().decode("utf-8")


def main():
    proc = subprocess.Popen([BIN, "web-serve", "--listen", "127.0.0.1:8081"])
    try:
        time.sleep(0.8)
        index = get("/")
        assert "anti-fraude" in index
        assert "RTCPeerConnection" in get("/app.js")
        assert "body" in get("/styles.css")
        print("[OK] assets web servidos (HTML/JS/CSS)")

        signal = {
            "room": "demo",
            "from": "tech1",
            "to": "guest2",
            "kind": "offer",
            "data": '{"type":"offer","sdp":"v=0"}',
        }
        assert json.loads(post("/api/signal", signal))["ok"] is True
        received = json.loads(get("/api/signal?room=demo&from=guest2"))
        assert len(received) == 1
        assert received[0]["kind"] == "offer"
        assert received[0]["data"] == signal["data"]
        assert json.loads(get("/api/signal?room=demo&from=guest2")) == []
        print("[OK] señalización offer -> guest y entrega única")
        print("SMOKE WEB OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
