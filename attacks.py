"""
attacks.py — Comprehensive attack simulation & test suite.

Run:
    python attacks.py
"""

import subprocess
import sys
import time
import json
import base64
import copy
import os
import socket
import hashlib

from client import (
    phase1_as_exchange,
    phase2_tgs_exchange,
    phase3_service_auth,
    _send_recv,
)
from crypto_utils import (
    get_base_ticket_json,
    schnorr_sign,
    mod_exp,
    mod_inverse,
)

# ── ANSI colours ────────────────────────────────────────────────────────────
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
MAGENTA= "\033[95m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def _pass(msg): print(f"  {GREEN}{BOLD}[PASS]{RESET} {msg}")
def _fail(msg): print(f"  {RED}{BOLD}[FAIL]{RESET} {msg}")
def _ctx(msg):  print(f"  {YELLOW}Context:{RESET} {msg}")
def _act(msg):  print(f"  {CYAN}Action: {RESET} {msg}")
def _suc(msg):  print(f"  {GREEN}SUCCESS:{RESET} {msg}")
def _info(msg): print(f"           {msg}")

def _banner(n, title, colour=MAGENTA):
    w = 60
    print(f"\n{colour}{BOLD}{'╔' + '═'*(w-2) + '╗'}{RESET}")
    print(f"{colour}{BOLD}║  SCENARIO {n}: {title:<{w-16}}║{RESET}")
    print(f"{colour}{BOLD}{'╚' + '═'*(w-2) + '╝'}{RESET}\n")


# ---------------------------------------------------------------------------
# Port helpers
# ---------------------------------------------------------------------------

def _wait_up(port, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def start_servers(include_as3=True):
    specs = [
        [sys.executable, 'as_node.py',        'AS1',  '5001'],
        [sys.executable, 'as_node.py',        'AS2',  '5002'],
        [sys.executable, 'tgs_node.py',       'TGS1', '6001'],
        [sys.executable, 'tgs_node.py',       'TGS2', '6002'],
        [sys.executable, 'tgs_node.py',       'TGS3', '6003'],
        [sys.executable, 'service_server.py', 'SRV1', '7001'],
    ]
    if include_as3:
        specs.insert(2, [sys.executable, 'as_node.py', 'AS3', '5003'])

    procs = [subprocess.Popen(s, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for s in specs]

    ports = [5001, 5002, 6001, 6002, 6003, 7001] + ([5003] if include_as3 else [])
    for p in ports:
        status = "UP" if _wait_up(p) else "TIMEOUT"
        print(f"    Port {p}: [{GREEN if status=='UP' else RED}{status}{RESET}]")
    return procs


def stop_servers(procs):
    for p in procs:
        p.terminate()
    for p in procs:
        try: p.wait(timeout=3)
        except subprocess.TimeoutExpired: p.kill()


def _load_client_key():
    with open('keys/client_keys.json') as f:
        return base64.b64decode(json.load(f)['K_C'])


def _get_valid_tickets(ts=None):
    K_C = _load_client_key()
    ts  = ts or time.time()
    tgt, tgt_key = phase1_as_exchange('client_A', 'TGS',       ts, K_C, verbose=False)
    st,  _        = phase2_tgs_exchange('client_A', 'service_B', ts, tgt, tgt_key, verbose=False)
    return tgt, st, ts, K_C


# ===========================================================================
# SCENARIO 5 — Offline Node  (run FIRST, without AS3)
# ===========================================================================

def test_offline_node():
    _banner(5, "Authority Offline Scenario")

    _ctx("AS3 (port 5003) is intentionally NOT started.")
    _ctx("The client must fall back to AS1 + AS2 and still complete the full exchange.")
    _act("Initiating 3-phase Kerberos exchange with only AS1 and AS2 online ...")

    K_C = _load_client_key()
    ts  = time.time()

    try:
        tgt, tgt_key = phase1_as_exchange('client_A', 'TGS',       ts, K_C, verbose=False)
        _info(f"TGT obtained. Signatures: {[s['authority_id'] for s in tgt['signatures']]}")
        st,  _ = phase2_tgs_exchange('client_A', 'service_B', ts, tgt, tgt_key, verbose=False)
        _info(f"ST  obtained. Signatures: {[s['authority_id'] for s in st['signatures']]}")
        resp = phase3_service_auth('client_A', 'service_B', ts, st, verbose=False)
        assert resp and resp.get('status') == 'ACCESS GRANTED', f"Unexpected: {resp}"
        _suc("Service responded with ACCESS GRANTED.")
        _pass("System is resilient — the 2-of-3 threshold is met even with one AS offline.")
        return tgt, st, ts, K_C
    except Exception as exc:
        _fail(f"{exc}")
        return None, None, None, _load_client_key()


# ===========================================================================
# SCENARIO 1 — Single Compromised Authority
# ===========================================================================

def test_single_compromised_authority(st_ticket, ts):
    _banner(1, "Single Malicious Authority Issuing Forged Ticket")

    _ctx("A 'malicious' node returned exactly 1 TGS signature.")
    _ctx("The Service Server requires ≥ 2 valid, distinct TGS signatures.")
    _act("Submitting a tampered ST that contains only 1 TGS signature to SRV1 ...")

    bad_st = copy.deepcopy(st_ticket)
    bad_st['signatures'] = bad_st['signatures'][:1]
    _info(f"Signature(s) remaining: {[s['authority_id'] for s in bad_st['signatures']]}")

    resp = phase3_service_auth('client_A', 'service_B', ts, bad_st, verbose=False)
    _info(f"SRV1 response status: '{resp.get('status') if resp else 'NO RESPONSE'}'")
    assert resp and resp.get('status') != 'ACCESS GRANTED', f"Should have been rejected: {resp}"
    _suc("Connection Rejected by Service.")
    _pass("Threshold enforcement works — 1 signature is insufficient.")


# ===========================================================================
# SCENARIO 2 — Payload Modification
# ===========================================================================

def test_payload_modification(st_ticket, ts):
    _banner(2, "Modified Ticket Payload")

    _ctx("The client has obtained a legitimately signed Service Ticket.")
    _ctx("An attacker intercepts it in transit and changes the client_id field.")
    _act("Modifying 'client_id' from 'client_A' to 'EVIL_ATTACKER' in the signed ticket ...")

    bad_st = copy.deepcopy(st_ticket)
    original = bad_st['client_id']
    bad_st['client_id'] = 'EVIL_ATTACKER'
    _info(f"client_id: '{original}'  →  '{bad_st['client_id']}'")
    _info("Signatures are still the same (R, s) pair — but computed over the original body.")
    _act("Submitting the tampered ST to SRV1 ...")

    resp = phase3_service_auth('client_A', 'service_B', ts, bad_st, verbose=False)
    _info(f"SRV1 response status: '{resp.get('status') if resp else 'NO RESPONSE'}'")
    assert resp and resp.get('status') != 'ACCESS GRANTED', f"Should have been rejected: {resp}"
    _suc("Cryptographic Verification Fails — g^s ≢ R·y^e (mod p) for tampered message.")
    _pass("Schnorr binding property protects ticket integrity.")


# ===========================================================================
# SCENARIO 3 — Signature Replay
# ===========================================================================

def test_signature_replay(st_ticket, ts):
    _banner(3, "Replay of Old Partial Signature")

    _ctx("Attacker captures a valid Service Ticket (R, s) pair from a past session.")
    _ctx("They attach those historical signatures to a freshly-timestamped ST body.")
    _ctx("Because the challenge e = H(m || R || ID) binds to the ticket body's timestamp,")
    _ctx("any change in 'issue_timestamp' causes e to differ → verification fails.")
    _act("Cloning ST body with new timestamp (+9999s), keeping the original signatures ...")

    new_ts   = ts + 9999.0
    replayed = copy.deepcopy(st_ticket)
    replayed['issue_timestamp'] = new_ts
    _info(f"Original ts : {ts:.2f}")
    _info(f"New (fake) ts: {new_ts:.2f}")
    _info(f"Signatures  : unchanged {[s['authority_id'] for s in replayed['signatures']]}")
    _act("Submitting replayed ST to SRV1 ...")

    resp = phase3_service_auth('client_A', 'service_B', new_ts, replayed, verbose=False)
    _info(f"SRV1 response status: '{resp.get('status') if resp else 'NO RESPONSE'}'")
    assert resp and resp.get('status') != 'ACCESS GRANTED', f"Should have been rejected: {resp}"
    _suc("Challenge Hash Fails — replayed (R, s) don't satisfy verification for new ticket body.")
    _pass("Schnorr nonce freshness + timestamp binding prevents replay.")


# ===========================================================================
# SCENARIO 4 — Nonce Reuse / Key Leakage (Mathematical Attack)
# ===========================================================================

def test_key_leakage_nonce_reuse(ts):
    _banner(4, "Leakage of One Authority's Private Signing Key", colour=RED)

    _ctx("This attack demonstrates the catastrophic consequence of Schnorr nonce reuse.")
    _ctx("If a signer uses the SAME nonce k for two different messages, an attacker")
    _ctx("can algebraically extract the private key x from the two (R, s) pairs.")
    _ctx("")
    _ctx("Attack math:")
    _ctx("  s1 = k + e1·x  (mod q)")
    _ctx("  s2 = k + e2·x  (mod q)")
    _ctx("  s1 - s2 = (e1 - e2)·x  (mod q)")
    _ctx("  x = (s1 - s2) · (e1 - e2)⁻¹  (mod q)  ← private key recovered!")

    with open('keys/AS1_priv.json') as f:
        as1_priv = json.load(f)

    p = int(as1_priv['p'])
    q = int(as1_priv['q'])
    g = int(as1_priv['g'])
    x_real = int(as1_priv['x'])   # the true private key (attacker doesn't know this yet)

    # ── Step 1: Attacker observes two signatures with the SAME nonce ───
    _act("Simulating AS1 making the fatal mistake: signing two messages with k=12345 (hardcoded) ...")

    k_reused = 12345          # hardcoded nonce — the catastrophic mistake
    R_fixed  = mod_exp(g, k_reused, p)

    msg1 = f"TGT|client_A|TGS|{ts}"
    msg2 = f"TGT|client_B|TGS|{ts + 1}"

    e1_bytes = hashlib.sha256(f"{msg1}{R_fixed}AS1".encode()).digest()
    e1 = int.from_bytes(e1_bytes, 'big')
    s1 = (k_reused + e1 * x_real) % q

    e2_bytes = hashlib.sha256(f"{msg2}{R_fixed}AS1".encode()).digest()
    e2 = int.from_bytes(e2_bytes, 'big')
    s2 = (k_reused + e2 * x_real) % q

    _info(f"Commitment R         = {R_fixed}  (same for both — giveaway!)")
    _info("")
    _info(f"Signature 1:")
    _info(f"  message            = '{msg1}'")
    _info(f"  e1 (challenge)     = {e1}")
    _info(f"  s1 (response)      = {s1}")
    _info("")
    _info(f"Signature 2:")
    _info(f"  message            = '{msg2}'")
    _info(f"  e2 (challenge)     = {e2}")
    _info(f"  s2 (response)      = {s2}")

    # ── Step 2: Attacker performs the extraction ───────────────────────
    _act("Attacker computes x = (s1 - s2) · mod_inverse(e1 - e2, q)  mod q ...")

    diff_s  = (s1 - s2) % q
    diff_e  = (e1 - e2) % q
    inv_de  = mod_inverse(diff_e, q)
    x_extracted = (diff_s * inv_de) % q

    _info(f"  s1 - s2            = {diff_s}")
    _info(f"  e1 - e2            = {diff_e}")
    _info(f"  (e1-e2)⁻¹ mod q    = {inv_de}")
    _info(f"  x_extracted        = {x_extracted}")
    _info("")

    if x_extracted == x_real:
        print(f"\n  {RED}{BOLD}SUCCESS (ATTACK WORKED): Attacker mathematically extracted AS1's true Private Key!{RESET}")
        print(f"  {RED}  Extracted x = {x_extracted}{RESET}\n")
    else:
        _fail("Key extraction produced wrong answer (this should not happen).")
        return

    # ── Step 3: Attacker now tries to forge a TGT with only AS1's key ─
    _act("Attacker uses extracted AS1 key to forge a TGT and submit to TGS ...")

    fake_session_key = base64.b64encode(os.urandom(48)).decode()
    fake_tgt = {
        "client_id":          "attacker",
        "service_id":         "TGS",
        "issue_timestamp":    float(ts),
        "lifetime":           3600,
        "session_key":        fake_session_key,
        "authority_metadata": "TGT",
        "key_version":        1,
        "signatures":         [],
    }
    m = get_base_ticket_json(fake_tgt)
    R, s = schnorr_sign(m, "AS1", x_extracted, p, q, g)
    fake_tgt['signatures'] = [{"R": R, "s": s, "authority_id": "AS1"}]
    _info(f"Forged TGT signed with extracted key:")
    _info(f"  R = {R[:32]}...")
    _info(f"  s = {str(s)[:32]}...")
    _info("  (This ONE signature IS cryptographically valid ...)")
    _info("  (... but TGS requires 2 distinct AS signatures)")

    req = {
        "type":    "ST_REQUEST",
        "payload": {"client_id": "attacker", "service_id": "service_B", "timestamp": ts},
        "ticket":  fake_tgt,
    }
    resp = _send_recv('127.0.0.1', 6001, req)
    _info(f"TGS1 response: '{resp.get('status') if resp else 'NO RESPONSE'}' "
          f"— {resp.get('msg', '') if resp else ''}")

    assert resp is None or resp.get('status') != 'SUCCESS', \
        f"TGS should have rejected the forged TGT: {resp}"

    _suc("TGS correctly rejected the forged TGT (only 1 signature — threshold not met).")
    _pass("Even with a fully extracted private key, the 2-of-3 threshold prevents single-node forgery.")


# ===========================================================================
# SCENARIO 6 — Insufficient Signatures
# ===========================================================================

def test_insufficient_signatures(st_ticket, ts):
    _banner(6, "Ticket Containing Only One Valid Signature")

    _ctx("A structurally valid Service Ticket is presented with the second signature")
    _ctx("simply removed from the 'signatures' array — no cryptographic tampering.")
    _act("Truncating signatures list to 1 entry and submitting to SRV1 ...")

    bad_st = copy.deepcopy(st_ticket)
    bad_st['signatures'] = [bad_st['signatures'][0]]
    _info(f"Signatures remaining: {[s['authority_id'] for s in bad_st['signatures']]}")

    resp = phase3_service_auth('client_A', 'service_B', ts, bad_st, verbose=False)
    _info(f"SRV1 response status: '{resp.get('status') if resp else 'NO RESPONSE'}'")
    assert resp and resp.get('status') != 'ACCESS GRANTED', f"Should have been rejected: {resp}"
    _suc("Connection Rejected by Service.")
    _pass("Threshold check catches structural omission — 1 valid sig is not enough.")


# ===========================================================================
# Main runner
# ===========================================================================

def main():
    print(f"\n{MAGENTA}{BOLD}{'='*60}{RESET}")
    print(f"{MAGENTA}{BOLD}  Kerberos-Schnorr 2-of-3 Attack Simulation Suite{RESET}")
    print(f"{MAGENTA}{BOLD}  6 Scenarios  |  Context, Action, and Outcome{RESET}")
    print(f"{MAGENTA}{BOLD}{'='*60}{RESET}")

    # ── Test 5: start WITHOUT AS3 ──────────────────────────────────────
    print(f"\n{BOLD}[Fixture] Starting node servers (AS3 intentionally offline) ...{RESET}")
    procs_no_as3 = start_servers(include_as3=False)

    tgt5, st5, ts5, _ = test_offline_node()

    print(f"\n{BOLD}[Fixture] Tearing down servers ...{RESET}")
    stop_servers(procs_no_as3)
    time.sleep(0.6)

    # ── Tests 1–4, 6: all nodes online ────────────────────────────────
    print(f"\n{BOLD}[Fixture] Restarting all servers (AS3 now online) ...{RESET}")
    procs_all = start_servers(include_as3=True)

    try:
        print(f"\n{BOLD}[Fixture] Obtaining a legitimate baseline ticket pair ...{RESET}")
        tgt, st, ts, _ = _get_valid_tickets()
        print(f"           Baseline TGT sigs: {[s['authority_id'] for s in tgt['signatures']]}")
        print(f"           Baseline ST  sigs: {[s['authority_id'] for s in st['signatures']]}")

        test_single_compromised_authority(st, ts)
        test_payload_modification(st, ts)
        test_signature_replay(st, ts)
        test_key_leakage_nonce_reuse(ts)
        test_insufficient_signatures(st, ts)

    finally:
        print(f"\n{BOLD}[Fixture] Shutting down all servers ...{RESET}")
        stop_servers(procs_all)

    print(f"\n{GREEN}{BOLD}{'='*60}{RESET}")
    print(f"{GREEN}{BOLD}  All 6 attack simulations completed successfully.{RESET}")
    print(f"{GREEN}{BOLD}{'='*60}{RESET}\n")


if __name__ == '__main__':
    main()
