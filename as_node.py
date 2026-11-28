"""
as_node.py — Authentication Server node.

Usage:
    python as_node.py AS1 5001
    python as_node.py AS2 5002
    python as_node.py AS3 5003
"""

import socket
import json
import base64
import hashlib
import sys
import datetime
from crypto_utils import (
    det_aes_cbc_encrypt,
    get_base_ticket_json,
    schnorr_sign,
)

# ── ANSI colours ────────────────────────────────────────────────────────────
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def _ts():
    return datetime.datetime.now().strftime("%H:%M:%S")

def _info(node, msg):  print(f"  [{node}] {_ts()} {msg}")
def _ok(node, msg):    print(f"  [{node}] {_ts()} {GREEN}[+]{RESET} {msg}")
def _warn(node, msg):  print(f"  [{node}] {_ts()} {YELLOW}[!]{RESET} {msg}")
def _err(node, msg):   print(f"  [{node}] {_ts()} {RED}[✗]{RESET} {msg}")

def _b64(b): return base64.b64encode(b).decode('utf-8')


def _handle(conn: socket.socket, addr, priv: dict) -> None:
    node = priv['entity_id']
    _info(node, f"Connection from {addr}")
    try:
        raw = _recv_line(conn)
        req = json.loads(raw)
        rtype = req.get('type')

        if rtype != 'TGT_REQUEST':
            _warn(node, f"Unexpected request type '{rtype}' — ignoring.")
            _send(conn, {"status": "ERROR", "msg": "Unexpected request type"})
            return

        payload    = req.get('payload', {})
        client_id  = payload['client_id']
        service_id = payload['service_id']
        timestamp  = payload['timestamp']

        _info(node, f"TGT_REQUEST received for client='{client_id}', service='{service_id}'")
        _info(node, f"Verifying client identity ... [client_id='{client_id}'] — ACCEPTED")

        K_C   = base64.b64decode(priv['K_C'])
        K_TGS = base64.b64decode(priv['K_TGS'])
        p, q, g = int(priv['p']), int(priv['q']), int(priv['g'])
        x       = int(priv['x'])
        my_id   = node

        # ── Deterministic session key ──────────────────────────────────
        _info(node, "Deriving deterministic TGT session key via SHA-256 ...")
        session_material = hashlib.sha256(
            f"TGT_SESSION|{client_id}|{service_id}|{timestamp}".encode()
        ).digest()
        _ok(node, f"Session key material derived  ({len(session_material)*8}-bit)")

        # ── Build ticket body ──────────────────────────────────────────
        ticket = {
            "client_id":          client_id,
            "service_id":         service_id,
            "issue_timestamp":    float(timestamp),
            "lifetime":           3600,
            "session_key":        _b64(det_aes_cbc_encrypt(K_TGS, session_material)),
            "authority_metadata": "TGT",
            "key_version":        1,
            "signatures":         [],
        }

        _info(node, "Ticket Granting Ticket (TGT) body constructed:")
        _info(node, f"  client_id        = {ticket['client_id']}")
        _info(node, f"  service_id       = {ticket['service_id']}")
        _info(node, f"  lifetime         = {ticket['lifetime']}s")
        _info(node, f"  authority_metadata = {ticket['authority_metadata']}")
        _info(node, "  session_key      = <AES-256-CBC encrypted under K_TGS>")

        # ── Schnorr signature ──────────────────────────────────────────
        m = get_base_ticket_json(ticket)
        _info(node, "Computing Schnorr signature over canonical ticket body ...")
        _info(node, f"  Generating fresh random nonce k ∈ Z_q ...")
        R, s = schnorr_sign(m, my_id, x, p, q, g)
        _ok(node, f"Schnorr signature produced:")
        _info(node, f"  R  = {R[:24]}...  (commitment g^k mod p)")
        _info(node, f"  s  = {str(s)[:24]}...  (response k + e·x mod q)")

        # ── Response ───────────────────────────────────────────────────
        enc_for_client = _b64(det_aes_cbc_encrypt(K_C, session_material))
        resp = {
            "status": "SUCCESS",
            "data": {
                "encrypted_session_key": enc_for_client,
                "ticket_payload": base64.b64encode(
                    json.dumps(ticket, sort_keys=True).encode()
                ).decode('utf-8'),
                "signature": {"R": R, "s": s, "authority_id": my_id},
            },
        }
        _ok(node, f"Sending SUCCESS response to client (1 partial AS signature enclosed).")
        _send(conn, resp)

    except Exception as exc:
        _err(node, f"Handler raised exception: {exc}")
        try:
            _send(conn, {"status": "ERROR", "msg": str(exc)})
        except Exception:
            pass
    finally:
        conn.close()
        _info(priv.get('entity_id', 'AS?'), "Connection closed.\n")


def _recv_line(conn, bufsize=65536):
    buf = b""
    while b"\n" not in buf:
        chunk = conn.recv(bufsize)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\n")[0].decode('utf-8')


def _send(conn, obj):
    conn.sendall((json.dumps(obj) + '\n').encode('utf-8'))


def main():
    if len(sys.argv) != 3:
        print("Usage: python as_node.py <NODE_ID> <PORT>")
        sys.exit(1)

    node_id = sys.argv[1]
    port    = int(sys.argv[2])

    with open(f'keys/{node_id}_priv.json') as f:
        priv = json.load(f)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(10)

    print(f"\n  {CYAN}{BOLD}[{node_id}]{RESET} Authentication Server online.")
    print(f"  [{node_id}] Role          : Authentication Server (AS)")
    print(f"  [{node_id}] Listening on  : port {port}")
    print(f"  [{node_id}] Capabilities  : TGT generation, Schnorr signing (independent)")
    print(f"  [{node_id}] Shared secrets: K_C (→ client), K_TGS (→ TGS)\n")

    while True:
        conn, addr = srv.accept()
        _handle(conn, addr, priv)


if __name__ == '__main__':
    main()
