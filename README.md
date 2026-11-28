# Lab 3: Kerberos Under Partial Compromise

This repository contains a Kerberos-inspired authentication system resilient to partial authority compromise, utilizing a 2-of-3 Schnorr multi-signature scheme. 

## Prerequisites
* Python 3.8+
* `cryptography` library (strictly used for AES-256-CBC and SHA-256; all asymmetric operations are implemented manually).

```bash
pip install cryptography

```

## System Execution

### Option A: Automated Test Suite (Recommended)

**1. Generate Cryptographic Keys**
First, bootstrap the environment by generating the safe primes and all entity key pairs. This uses a manual Miller-Rabin test, so it may take up to 60 seconds to find a 256-bit safe prime.

```bash
python master_keygen.py

```

**2. Run Automated Attack Simulations**
The `attacks.py` script acts as an orchestration harness. It programmatically spins up the required AS, TGS, and Service Server nodes as background processes, runs the 6 mandatory attack scenarios, and gracefully tears down the environment.

```bash
python attacks.py

```

*Expected Output:* All 6 tests should output `[PASS]`, demonstrating resilience against offline nodes, single-node compromise, payload tampering, signature replay, key leakage, and insufficient signatures.

---

### Option B: Manual Execution

If you want to see the socket communication in action or test the client yourself, you can spin up the distributed nodes manually.

**1. Generate Keys (if not already done)**

```bash
python master_keygen.py

```

**2. Start the Server Nodes**
Open separate terminal windows (or use terminal multiplexing like `tmux` or `screen`) and start each authority on its assigned port:

*Authentication Servers:*

```bash
python as_node.py AS1 5001
python as_node.py AS2 5002
python as_node.py AS3 5003

```

*Ticket Granting Servers:*

```bash
python tgs_node.py TGS1 6001
python tgs_node.py TGS2 6002
python tgs_node.py TGS3 6003

```

*Service Server:*

```bash
python service_server.py SRV1 7001

```

**3. Run the Client**
Open one final terminal and execute the client protocol. The client will automatically orchestrate Phase 1, Phase 2, and Phase 3, printing out its progress as it gathers signatures and requests access.

```bash
python client.py

```

*Expected Output:* You will see the client collect signatures from the AS and TGS clusters, followed by an `ACCESS GRANTED` message from the Service Server.

**4. Teardown**
When finished testing manually, `Ctrl+C` in the server terminals to close the sockets, or run the provided `cleanup.sh` script to kill any lingering processes on ports 5001-7001.

## Performance Analysis
Measured on the development machine (Python 3.12, Linux x86-64, AMD Ryzen 5 5600U), using **fully manual Python implementations** for all asymmetric math (no C-optimized `pow()`):

| Operation | What's happening under the hood | Observed Time |
|---|---|---|
| **256-bit Safe Prime Generation** | Candidate search + Manual Miller-Rabin primality testing | **~0.5–3s** |
| **Schnorr Key Generation** | 1× manual `mod_exp` (`g^x mod p`) | **~0.3ms** |
| **Manual `mod_exp` (256-bit)** | Binary square-and-multiply algorithm in pure Python | **~0.3ms** |
| **Schnorr Signature Generation** | 1× manual `mod_exp` (`g^k mod p`) + SHA-256 + modular arithmetic | **~0.30ms** |
| **Schnorr Signature Verification** | 2× manual `mod_exp` (`g^s`, `y^e mod p`) + modular multiply | **~0.60ms** |
| **Deterministic AES-256-CBC** | Hardware-accelerated symmetric cipher via `cryptography` | **~0.015ms** |
| **Full Phase 1–3 Client Handshake** | 2× AS sigs + 2× TGS sigs + AES decryptions + TCP bounds | **~10–30ms** |

The table empirically demonstrates that the manual large-integer modular exponentiations required for the threshold signatures impose around a **~20x to ~30x computational overhead** compared to standard, hardware-accelerated symmetric AES operations, confirming the expected bottleneck in multi-authority Kerberos.
