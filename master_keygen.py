"""
master_keygen.py
Bootstrap script — run once to generate all cryptographic material.
"""

import json
import os
import base64
from crypto_utils import generate_schnorr_params, schnorr_keygen


ENTITIES = ['AS1', 'AS2', 'AS3', 'TGS1', 'TGS2', 'TGS3', 'SRV1']
KEYS_DIR = 'keys'

CYAN  = "\033[96m"
GREEN = "\033[92m"
YELLOW= "\033[93m"
BOLD  = "\033[1m"
RESET = "\033[0m"

def _log(msg):      print(f"  {msg}")
def _ok(msg):       print(f"  {GREEN}[+]{RESET} {msg}")
def _section(msg):  print(f"\n{CYAN}{BOLD}{'─'*55}{RESET}\n  {BOLD}{msg}{RESET}\n{CYAN}{'─'*55}{RESET}")
def _b64(b): return base64.b64encode(b).decode('utf-8')
def _write(path, obj):
    with open(path, 'w') as f:
        json.dump(obj, f, indent=2)


def main():
    os.makedirs(KEYS_DIR, exist_ok=True)

    print(f"\n{BOLD}{'='*55}{RESET}")
    print(f"  {CYAN}{BOLD}Initializing Trusted Setup for Distributed Kerberos...{RESET}")
    print(f"{BOLD}{'='*55}{RESET}")

    # ------------------------------------------------------------------
    # 1. Global Schnorr parameters
    # ------------------------------------------------------------------
    _section("Step 1 — Global Schnorr Parameter Generation")
    _log("Running Miller-Rabin primality tests to generate a 256-bit safe prime p = 2q + 1 ...")
    _log("This is the most computationally expensive step — please wait.")

    p, q, g = generate_schnorr_params(bits=256)

    _ok(f"Safe prime p generated  ({len(str(p))} decimal digits)")
    _ok(f"Sophie Germain prime q  = (p-1)/2  [order of signing subgroup]")
    _ok(f"Generator g found       (g = h² mod p, order q)")
    _log(f"  p = {str(p)[:32]}...  (truncated)")
    _log(f"  q = {str(q)[:32]}...  (truncated)")
    _log(f"  g = {str(g)[:32]}...  (truncated)")

    _write(f'{KEYS_DIR}/global_params.json', {'p': str(p), 'q': str(q), 'g': str(g)})
    _ok("Global parameters written → keys/global_params.json")

    # ------------------------------------------------------------------
    # 2. Symmetric shared secrets
    # ------------------------------------------------------------------
    _section("Step 2 — Generating Long-Term Symmetric AES-256 Keys")
    _log("Sampling 3 independent 256-bit keys from the OS CSPRNG ...")

    K_C   = os.urandom(32)
    K_TGS = os.urandom(32)
    K_SRV = os.urandom(32)

    _ok("K_C   (Client ↔ AS)    — 256 bits")
    _ok("K_TGS (AS ↔ TGS)       — 256 bits  [seals the TGT session key]")
    _ok("K_SRV (TGS ↔ Service)  — 256 bits  [seals the ST session key]")

    _write(f'{KEYS_DIR}/client_keys.json', {'K_C': _b64(K_C)})
    _ok("Client key bundle written → keys/client_keys.json")

    # ------------------------------------------------------------------
    # 3. Per-entity Schnorr key pairs
    # ------------------------------------------------------------------
    _section("Step 3 — Per-Entity Schnorr Key Pair Generation")
    _log("Generating independent (x_i, y_i) pairs where y_i = g^x_i mod p ...")
    _log("")

    AS_entities  = [e for e in ENTITIES if e.startswith('AS')]
    TGS_entities = [e for e in ENTITIES if e.startswith('TGS')]
    SRV_entities = [e for e in ENTITIES if e.startswith('SRV')]

    print(f"  {YELLOW}Generating AS node keys ...{RESET}")
    for entity in AS_entities:
        x, y = schnorr_keygen(p, q, g)
        priv = {'entity_id': entity, 'x': str(x), 'p': str(p), 'q': str(q), 'g': str(g),
                'K_C': _b64(K_C), 'K_TGS': _b64(K_TGS)}
        _write(f'{KEYS_DIR}/{entity}_priv.json', priv)
        _write(f'{KEYS_DIR}/{entity}_pub.json',  {'entity_id': entity, 'y': str(y)})
        _ok(f"{entity}  private key x stored → keys/{entity}_priv.json")
        _ok(f"{entity}  public  key y stored → keys/{entity}_pub.json")

    print(f"\n  {YELLOW}Generating TGS node keys ...{RESET}")
    for entity in TGS_entities:
        x, y = schnorr_keygen(p, q, g)
        priv = {'entity_id': entity, 'x': str(x), 'p': str(p), 'q': str(q), 'g': str(g),
                'K_TGS': _b64(K_TGS), 'K_SRV': _b64(K_SRV)}
        _write(f'{KEYS_DIR}/{entity}_priv.json', priv)
        _write(f'{KEYS_DIR}/{entity}_pub.json',  {'entity_id': entity, 'y': str(y)})
        _ok(f"{entity}  private key x stored → keys/{entity}_priv.json")
        _ok(f"{entity}  public  key y stored → keys/{entity}_pub.json")

    print(f"\n  {YELLOW}Generating Service Server key ...{RESET}")
    for entity in SRV_entities:
        x, y = schnorr_keygen(p, q, g)
        priv = {'entity_id': entity, 'x': str(x), 'p': str(p), 'q': str(q), 'g': str(g),
                'K_SRV': _b64(K_SRV)}
        _write(f'{KEYS_DIR}/{entity}_priv.json', priv)
        _write(f'{KEYS_DIR}/{entity}_pub.json',  {'entity_id': entity, 'y': str(y)})
        _ok(f"{entity}  private key x stored → keys/{entity}_priv.json")
        _ok(f"{entity}  public  key y stored → keys/{entity}_pub.json")

    # ------------------------------------------------------------------
    # 4. Done
    # ------------------------------------------------------------------
    _section("Step 4 — Distributing Keys to Respective Entities")
    _log("Key assignment summary:")
    _log("  AS1, AS2, AS3   receive: x_i, y_i, K_C, K_TGS")
    _log("  TGS1/2/3        receive: x_i, y_i, K_TGS, K_SRV")
    _log("  SRV1            receives: x_i, y_i, K_SRV")
    _log("  Client          receives: K_C  (to decrypt its session key)")
    _ok("All key files written cleanly.  No cross-contamination of secrets.")

    print(f"\n{BOLD}{'='*55}{RESET}")
    print(f"  {GREEN}{BOLD}Setup Complete! All keys dumped to the 'keys/' directory.{RESET}")
    print(f"{BOLD}{'='*55}{RESET}\n")


if __name__ == '__main__':
    main()
