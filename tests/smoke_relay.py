"""Smoke test del relay TCP: registro -> rendezvous -> reenvío E2E opaco.

Uso: python tests/smoke_relay.py
Requiere el binario compilado (`cargo build -p aegis-cli`).
"""
import argparse
import os
import socket
import ssl
import struct
import subprocess
import sys
import time
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "aegis.exe")
ADDR = ("127.0.0.1", 7071)

MAGIC = b"AGDS"
MSG_REGISTER = 0x03
MSG_REGISTER_ACK = 0x04
MSG_RENDEZVOUS_REQUEST = 0x05
MSG_RENDEZVOUS_RESPONSE = 0x06
MSG_RELAY_DATA = 0x07


def frame(msg_type, session_id, payload):
    header = MAGIC + bytes([1, msg_type]) + struct.pack("<HHI", 0, session_id, len(payload))
    crc = zlib.crc32(header + payload) & 0xFFFFFFFF
    return header + struct.pack("<I", crc) + payload


def recv_frame(sock):
    head = b""
    while len(head) < 18:
        chunk = sock.recv(18 - len(head))
        if not chunk:
            raise EOFError("servidor cerró la conexión")
        head += chunk
    assert head[:4] == MAGIC, head[:4]
    length = struct.unpack("<I", head[10:14])[0]
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("payload incompleto")
        payload += chunk
    crc = struct.unpack("<I", head[14:18])[0]
    assert zlib.crc32(head[:14] + payload) & 0xFFFFFFFF == crc, "checksum inválido"
    return head[5], struct.unpack("<H", head[8:10])[0], payload


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tls", action="store_true", help="usar TLS 1.3")
    parser.add_argument("--cert-dir", default="dev-cert")
    args = parser.parse_args()

    cmd = [BIN, "serve", "--listen", "127.0.0.1:7071"]
    if args.tls:
        cmd += [
            "--cert",
            os.path.join(args.cert_dir, "cert.pem"),
            "--key",
            os.path.join(args.cert_dir, "key.pem"),
        ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(0.8)
        context = None
        if args.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False  # certificado de desarrollo autofirmado
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["aegisdesk/1"])

        def connect():
            sock = socket.create_connection(ADDR, timeout=5)
            return context.wrap_socket(sock, server_hostname="localhost") if context else sock

        a = connect()
        b = connect()
        if args.tls:
            print("[OK] TLS negociado: %s" % a.version())
            assert a.version() == "TLSv1.3", "se esperaba TLS 1.3"

        id_a, key_a = bytes([1]) * 32, bytes([10]) * 32
        id_b, key_b = bytes([2]) * 32, bytes([20]) * 32

        a.sendall(frame(MSG_REGISTER, 0, id_a + key_a))
        b.sendall(frame(MSG_REGISTER, 0, id_b + key_b))
        assert recv_frame(a)[0] == MSG_REGISTER_ACK
        assert recv_frame(b)[0] == MSG_REGISTER_ACK
        print("[OK] registro de dos dispositivos")

        session = 42
        a.sendall(frame(MSG_RENDEZVOUS_REQUEST, 0, id_b + struct.pack("<H", session)))
        kind, sid, payload = recv_frame(a)
        assert kind == MSG_RENDEZVOUS_RESPONSE and sid == session, (kind, sid)
        print("[OK] rendezvous (modo relay=%d)" % payload[2])

        ciphertext = bytes(range(48))  # 48 bytes: 12 nonce + 32 "cifrado" + tag simulado
        a.sendall(frame(MSG_RELAY_DATA, session, ciphertext))
        kind, sid, received = recv_frame(b)
        assert kind == MSG_RELAY_DATA and sid == session
        assert received == ciphertext, "el relay alteró el payload"
        print("[OK] reenvío opaco: %d bytes idénticos" % len(received))

        a.close()
        b.close()
        print("SMOKE TEST OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
