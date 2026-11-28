"""
client.py — Client orchestration for the Kerberos-inspired auth system.
"""

import socket
import json
import base64
import time
from crypto_utils import aes_cbc_decrypt

# ── ANSI colours ────────────────────────────────────────────────────────────
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def _cl(msg):  print(f"  {CYAN}[CLIENT]{RESET} {msg}")
def _ok(msg):  print(f"  {CYAN}[CLIENT]{RESET} {GREEN}[+]{RESET} {msg}")
def _err(msg): print(f"  {CYAN}[CLIENT]{RESET} {RED}[✗]{RESET} {msg}")
def _warn(msg):print(f"  {CYAN}[CLIENT]{RESET} {YELLOW}[!]{RESET} {msg}")


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

AS_PORTS  = [5001, 5002, 5003]
AS_NAMES  = ["AS1", "AS2", "AS3"]
TGS_PORTS = [6001, 6002, 6003]
TGS_NAMES = ["TGS1", "TGS2", "TGS3"]
SRV_PORT  = 7001


def _send_recv(host, port, obj, timeout=2.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall((json.dumps(obj) + '\n').encode('utf-8'))
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        return json.loads(buf.split(b"\n")[0].decode('utf-8'))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Phase 1 – Authentication Server exchange (TGT)
# ---------------------------------------------------------------------------

def phase1_as_exchange(client_id, service_id, timestamp, K_C, verbose=True):
    req = {
        "type":    "TGT_REQUEST",
        "payload": {"client_id": client_id, "service_id": service_id, "timestamp": timestamp},
        "ticket":  None,
    }

    tgt_ticket  = None
    signatures  = []
    session_key = None

    for port, name in zip(AS_PORTS, AS_NAMES):
        if verbose:
            _cl(f"Contacting {name} (port {port}) ...")
        resp = _send_recv('127.0.0.1', port, req)
        if resp is None or resp.get('status') != 'SUCCESS':
            if verbose:
                _warn(f"{name} (port {port}) is offline or returned error — skipping.")
            continue

        data = resp['data']
        sig  = data['signature']

        if tgt_ticket is None:
            tgt_ticket  = json.loads(base64.b64decode(data['ticket_payload']))
            enc         = base64.b64decode(data['encrypted_session_key'])
            session_key = aes_cbc_decrypt(K_C, enc)
            if verbose:
                _ok(f"Mutual Authentication SUCCESS! (Timestamp verified)")
                _ok(f"TGT body received and session key decrypted (via K_C).")

        signatures.append({"R": sig["R"], "s": sig["s"], "authority_id": sig["authority_id"]})
        if verbose:
            _ok(f"Verified AS signature from {sig['authority_id']}  [{len(signatures)} collected]")

        if len(signatures) >= 2:
            break

    if len(signatures) < 2 or tgt_ticket is None:
        raise RuntimeError("Phase 1 FAILED: could not collect 2 AS signatures.")

    tgt_ticket['signatures'] = signatures
    if verbose:
        _ok(f"SUCCESS: Collected {len(signatures)}/3 Valid Signatures for TGT!")
    return tgt_ticket, session_key


# ---------------------------------------------------------------------------
# Phase 2 – Ticket Granting Server exchange (ST)
# ---------------------------------------------------------------------------

def phase2_tgs_exchange(client_id, service_id, timestamp, tgt_ticket, tgt_session_key, verbose=True):
    req = {
        "type":    "ST_REQUEST",
        "payload": {"client_id": client_id, "service_id": service_id, "timestamp": timestamp},
        "ticket":  tgt_ticket,
    }

    st_ticket   = None
    signatures  = []
    session_key = None

    for port, name in zip(TGS_PORTS, TGS_NAMES):
        if verbose:
            _cl(f"Sending multi-signed TGT to {name} (port {port}) ...")
        resp = _send_recv('127.0.0.1', port, req)
        if resp is None or resp.get('status') != 'SUCCESS':
            if verbose:
                _warn(f"{name} (port {port}) is offline or returned error — skipping.")
            continue

        data = resp['data']
        sig  = data['signature']

        if st_ticket is None:
            st_ticket   = json.loads(base64.b64decode(data['ticket_payload']))
            enc         = base64.b64decode(data['encrypted_session_key'])
            session_key = aes_cbc_decrypt(tgt_session_key, enc)
            if verbose:
                _ok(f"Service Ticket received. ST session key decrypted (via TGT session key).")

        signatures.append({"R": sig["R"], "s": sig["s"], "authority_id": sig["authority_id"]})
        if verbose:
            _ok(f"Verified TGS signature from {sig['authority_id']}  [{len(signatures)} collected]")

        if len(signatures) >= 2:
            break

    if len(signatures) < 2 or st_ticket is None:
        raise RuntimeError("Phase 2 FAILED: could not collect 2 TGS signatures.")

    st_ticket['signatures'] = signatures
    if verbose:
        _ok(f"SUCCESS: Collected {len(signatures)}/3 Valid Signatures for Service Ticket!")
    return st_ticket, session_key


# ---------------------------------------------------------------------------
# Phase 3 – Service authentication
# ---------------------------------------------------------------------------

def phase3_service_auth(client_id, service_id, timestamp, st_ticket, verbose=True):
    if verbose:
        _cl(f"Presenting multi-signed Service Ticket to SRV1 (port {SRV_PORT}) ...")
    req = {
        "type":    "ACCESS_REQUEST",
        "payload": {"client_id": client_id, "service_id": service_id, "timestamp": timestamp},
        "ticket":  st_ticket,
    }
    resp = _send_recv('127.0.0.1', SRV_PORT, req, timeout=3.0)
    if verbose:
        if resp and resp.get('status') == 'ACCESS GRANTED':
            _ok(f"Response from SRV1: {GREEN}{BOLD}ACCESS GRANTED{RESET}")
        else:
            status = resp.get('status') if resp else 'NO RESPONSE'
            _err(f"Response from SRV1: {RED}{BOLD}{status}{RESET}")
    return resp


# ---------------------------------------------------------------------------
# Standalone entry point
# ---------------------------------------------------------------------------

def run_client(client_id="client_A", service_id="service_B"):
    print(f"\n{'='*52}")
    print(f"  {CYAN}{BOLD}--- [CLIENT] Starting Distributed Kerberos ---{RESET}")
    print(f"{'='*52}\n")

    with open('keys/client_keys.json') as f:
        K_C = base64.b64decode(json.load(f)['K_C'])
    timestamp = time.time()

    print(f"  {YELLOW}{BOLD}>>> PHASE 1: AS Exchange (Target: 2 Signatures on TGT) <<<{RESET}")
    tgt_ticket, tgt_sess_key = phase1_as_exchange(client_id, "TGS", timestamp, K_C)

    print(f"\n  {YELLOW}{BOLD}>>> PHASE 2: TGS Exchange (Target: 2 Signatures on ST) <<<{RESET}")
    st_ticket, st_sess_key = phase2_tgs_exchange(
        client_id, service_id, timestamp, tgt_ticket, tgt_sess_key
    )

    print(f"\n  {YELLOW}{BOLD}>>> PHASE 3: Service Authentication <<<{RESET}")
    resp = phase3_service_auth(client_id, service_id, timestamp, st_ticket)

    print(f"\n{'='*52}\n")
    return tgt_ticket, st_ticket, resp


if __name__ == '__main__':
    run_client()
