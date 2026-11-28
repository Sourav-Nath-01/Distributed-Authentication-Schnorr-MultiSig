"""
tgs_node.py — Ticket Granting Server node.

Usage:
    python tgs_node.py TGS1 6001
    python tgs_node.py TGS2 6002
    python tgs_node.py TGS3 6003
"""

import socket
import json
import base64
import hashlib
import sys
import datetime
from crypto_utils import (
    aes_cbc_decrypt,
    det_aes_cbc_encrypt,
    get_base_ticket_json,
    schnorr_sign,
    schnorr_verify,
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

def _info(node, msg): print(f"  [{node}] {_ts()} {msg}")
def _ok(node, msg):   print(f"  [{node}] {_ts()} {GREEN}[+]{RESET} {msg}")
def _warn(node, msg): print(f"  [{node}] {_ts()} {YELLOW}[!]{RESET} {msg}")
def _err(node, msg):  print(f"  [{node}] {_ts()} {RED}[✗]{RESET} {msg}")
def _b64(b): return base64.b64encode(b).decode('utf-8')


def _load_as_pubs(priv):
    pubs = {}
    for i in range(1, 4):
        try:
            with open(f'keys/AS{i}_pub.json') as f:
                pub = json.load(f)
            pubs[f'AS{i}'] = int(pub['y'])
        except FileNotFoundError:
            pass
    return pubs


def _handle(conn, addr, priv, as_pubs):
    node = priv['entity_id']
    _info(node, f"Connection from {addr}")
    try:
        raw = _recv_line(conn)
        req = json.loads(raw)

        if req.get('type') != 'ST_REQUEST':
            _warn(node, f"Unexpected request type '{req.get('type')}' — ignoring.")
            _send(conn, {"status": "ERROR", "msg": "Unexpected request type"})
            return

        payload    = req.get('payload', {})
        tgt_ticket = req.get('ticket')
        client_id  = payload.get('client_id', '?')

        _info(node, f"ST_REQUEST received for client='{client_id}'")

        if not tgt_ticket or 'signatures' not in tgt_ticket:
            _err(node, "TGT missing or malformed — rejecting.")
            _send(conn, {"status": "ERROR", "msg": "Missing TGT"})
            return

        # ── Verify ≥2 distinct valid AS signatures ─────────────────────
        p, q, g = int(priv['p']), int(priv['q']), int(priv['g'])
        tgt_m   = get_base_ticket_json(tgt_ticket)
        valid   = 0
        seen    = set()
        n_sigs  = len(tgt_ticket['signatures'])

        _info(node, f"Verifying AS signatures on TGT  ({n_sigs} signature(s) present) ...")
        for sig in tgt_ticket['signatures']:
            auth = sig.get('authority_id', '')
            if auth in as_pubs and auth not in seen:
                y = as_pubs[auth]
                result = schnorr_verify(tgt_m, auth, sig['R'], sig['s'], y, p, q, g)
                if result:
                    valid += 1
                    seen.add(auth)
                    _ok(node, f"Signature from {auth} — VALID  ✓  (g^s ≡ R·y^e mod p)")
                else:
                    _warn(node, f"Signature from {auth} — INVALID  (verification equation failed)")
            elif auth in seen:
                _warn(node, f"Duplicate signature from {auth} — ignored")

        if valid < 2:
            _err(node, f"2-of-3 threshold NOT met: only {valid} valid AS signature(s).")
            _err(node, "TGT rejected — access to TGS denied.")
            _send(conn, {"status": "ERROR", "msg": f"Insufficient valid AS signatures ({valid}/2)"})
            return

        _ok(node, f"AS Signatures verified successfully (2-of-3 threshold met: {valid} valid).")

        # ── Decrypt TGT session key ────────────────────────────────────
        K_TGS = base64.b64decode(priv['K_TGS'])
        _info(node, "Decrypting TGT session key with K_TGS (proves TGT authenticity) ...")
        try:
            tgt_session_key = aes_cbc_decrypt(K_TGS, base64.b64decode(tgt_ticket['session_key']))
            _ok(node, "TGT session key decrypted successfully.")
        except Exception:
            _err(node, "TGT session key decryption FAILED — TGT may be forged.")
            _send(conn, {"status": "ERROR", "msg": "Invalid TGT session key"})
            return

        # ── Build Service Ticket ───────────────────────────────────────
        service_id = payload.get('service_id', '?')
        timestamp  = payload.get('timestamp')
        K_SRV      = base64.b64decode(priv['K_SRV'])
        x          = int(priv['x'])
        my_id      = node

        _info(node, f"Generating new Service Ticket for [{client_id}] → [{service_id}]")

        st_material = hashlib.sha256(
            f"ST_SESSION|{client_id}|{service_id}|{timestamp}".encode()
        ).digest()

        st_ticket = {
            "client_id":          client_id,
            "service_id":         service_id,
            "issue_timestamp":    float(timestamp),
            "lifetime":           3600,
            "session_key":        _b64(det_aes_cbc_encrypt(K_SRV, st_material)),
            "authority_metadata": "ST",
            "key_version":        1,
            "signatures":         [],
        }

        _info(node, "Service Ticket (ST) body constructed:")
        _info(node, f"  client_id        = {st_ticket['client_id']}")
        _info(node, f"  service_id       = {st_ticket['service_id']}")
        _info(node, f"  lifetime         = {st_ticket['lifetime']}s")

        st_m = get_base_ticket_json(st_ticket)
        _info(node, "Computing Schnorr signature over canonical ST body ...")
        R, s = schnorr_sign(st_m, my_id, x, p, q, g)
        _ok(node, f"Schnorr signature produced:")
        _info(node, f"  R  = {R[:24]}...  (commitment)")
        _info(node, f"  s  = {str(s)[:24]}...  (response)")

        resp = {
            "status": "SUCCESS",
            "data": {
                "encrypted_session_key": _b64(det_aes_cbc_encrypt(tgt_session_key, st_material)),
                "ticket_payload": base64.b64encode(
                    json.dumps(st_ticket, sort_keys=True).encode()
                ).decode('utf-8'),
                "signature": {"R": R, "s": s, "authority_id": my_id},
            },
        }
        _ok(node, "Sending SUCCESS response (1 partial TGS signature enclosed).")
        _send(conn, resp)

    except Exception as exc:
        _err(node, f"Handler raised exception: {exc}")
        try:
            _send(conn, {"status": "ERROR", "msg": str(exc)})
        except Exception:
            pass
    finally:
        conn.close()
        _info(priv.get('entity_id', 'TGS?'), "Connection closed.\n")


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
        print("Usage: python tgs_node.py <NODE_ID> <PORT>")
        sys.exit(1)

    node_id = sys.argv[1]
    port    = int(sys.argv[2])

    with open(f'keys/{node_id}_priv.json') as f:
        priv = json.load(f)

    as_pubs = _load_as_pubs(priv)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(10)

    print(f"\n  {CYAN}{BOLD}[{node_id}]{RESET} Ticket Granting Server online.")
    print(f"  [{node_id}] Role          : Ticket Granting Server (TGS)")
    print(f"  [{node_id}] Listening on  : port {port}")
    print(f"  [{node_id}] Threshold     : 2-of-3 AS signatures required on TGT")
    print(f"  [{node_id}] Loaded AS public keys: {sorted(as_pubs.keys())}\n")

    while True:
        conn, addr = srv.accept()
        _handle(conn, addr, priv, as_pubs)


if __name__ == '__main__':
    main()
