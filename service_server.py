"""
service_server.py — Service Server (SRV1).

Usage:
    python service_server.py SRV1 7001
"""

import socket
import json
import base64
import sys
import datetime
from crypto_utils import (
    aes_cbc_decrypt,
    get_base_ticket_json,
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


def _load_tgs_pubs():
    pubs = {}
    for i in range(1, 4):
        try:
            with open(f'keys/TGS{i}_pub.json') as f:
                pub = json.load(f)
            pubs[f'TGS{i}'] = int(pub['y'])
        except FileNotFoundError:
            pass
    return pubs


def _handle(conn, addr, priv, tgs_pubs):
    node = "SRV1"
    _info(node, f"Connection from {addr}")
    try:
        raw = _recv_line(conn)
        req = json.loads(raw)

        if req.get('type') != 'ACCESS_REQUEST':
            _warn(node, f"Unexpected request type '{req.get('type')}' — rejecting.")
            _send(conn, {"status": "DENIED", "msg": "Unexpected request type"})
            return

        st_ticket = req.get('ticket')
        client_id = req.get('payload', {}).get('client_id', '?')
        _info(node, f"ACCESS_REQUEST received from client='{client_id}'")

        if not st_ticket or 'signatures' not in st_ticket:
            _err(node, "Service Ticket missing or malformed — DENIED.")
            _send(conn, {"status": "DENIED", "msg": "Missing or malformed Service Ticket"})
            return

        # ── Verify ≥2 distinct valid TGS signatures ────────────────────
        p, q, g = int(priv['p']), int(priv['q']), int(priv['g'])
        st_m    = get_base_ticket_json(st_ticket)
        valid   = 0
        seen    = set()
        n_sigs  = len(st_ticket['signatures'])

        _info(node, f"Verifying TGS signatures on Service Ticket  ({n_sigs} signature(s) present) ...")
        for sig in st_ticket['signatures']:
            auth = sig.get('authority_id', '')
            if auth in tgs_pubs and auth not in seen:
                y = tgs_pubs[auth]
                result = schnorr_verify(st_m, auth, sig['R'], sig['s'], y, p, q, g)
                if result:
                    valid += 1
                    seen.add(auth)
                    _ok(node, f"Signature from {auth} — VALID  ✓  (g^s ≡ R·y^e mod p)")
                else:
                    _warn(node, f"Signature from {auth} — INVALID  (verification equation failed)")
            elif auth in seen:
                _warn(node, f"Duplicate signature from {auth} — ignored")

        if valid < 2:
            _err(node, f"2-of-3 threshold NOT met: only {valid} valid TGS signature(s).")
            _err(node, f"ACCESS DENIED for client='{client_id}'.")
            _send(conn, {"status": "DENIED", "msg": f"Insufficient TGS signatures ({valid}/2)"})
            return

        _ok(node, f"TGS Signatures verified  (2-of-3 threshold met: {valid} valid).")

        # ── Decrypt ST session key ─────────────────────────────────────
        K_SRV = base64.b64decode(priv['K_SRV'])
        _info(node, "Decrypting ST session key with K_SRV (proves ST authenticity) ...")
        try:
            _st_session_key = aes_cbc_decrypt(K_SRV, base64.b64decode(st_ticket['session_key']))
            _ok(node, "ST session key decrypted successfully — ST is authentic.")
        except Exception:
            _err(node, "ST session key decryption FAILED — ST may be forged.")
            _send(conn, {"status": "DENIED", "msg": "ST session key decryption failed"})
            return

        service_id = st_ticket.get('service_id', '?')
        print(f"\n  [{node}] {_ts()} {GREEN}{BOLD}★ ACCESS GRANTED ★{RESET}")
        print(f"  [{node}]   Client   : {client_id}")
        print(f"  [{node}]   Service  : {service_id}")
        print(f"  [{node}]   Reason   : 2-of-3 TGS threshold met + ST session key verified\n")

        _send(conn, {"status": "ACCESS GRANTED",
                     "msg": f"Welcome, {client_id}! Access to '{service_id}' granted."})

    except Exception as exc:
        _err(node, f"Handler raised exception: {exc}")
        try:
            _send(conn, {"status": "DENIED", "msg": str(exc)})
        except Exception:
            pass
    finally:
        conn.close()
        _info(node, "Connection closed.\n")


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
        print("Usage: python service_server.py <NODE_ID> <PORT>")
        sys.exit(1)

    node_id = sys.argv[1]
    port    = int(sys.argv[2])

    with open(f'keys/{node_id}_priv.json') as f:
        priv = json.load(f)

    tgs_pubs = _load_tgs_pubs()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(10)

    print(f"\n  {CYAN}{BOLD}[{node_id}]{RESET} Service Server online.")
    print(f"  [{node_id}] Role          : Final Service Resource (SRV)")
    print(f"  [{node_id}] Listening on  : port {port}")
    print(f"  [{node_id}] Threshold     : 2-of-3 TGS signatures required on ST")
    print(f"  [{node_id}] Loaded TGS public keys: {sorted(tgs_pubs.keys())}\n")

    while True:
        conn, addr = srv.accept()
        _handle(conn, addr, priv, tgs_pubs)


if __name__ == '__main__':
    main()
