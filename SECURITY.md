# Security Analysis: Schnorr Multi-Signature Kerberos

## 1. Why One Compromised Authority Cannot Forge Tickets
In our 2-of-3 threshold architecture, the Service Server strictly requires at least two valid Schnorr signatures from *distinct* authorities before granting access. If an attacker fully compromises a single authority (e.g., AS1), they obtain the private key share $x_1$. With this, they can generate a valid signature $(R_1, s_1)$ for any forged ticket. However, because the threshold is 2, the attacker still requires a second signature $(R_2, s_2)$. Without knowing $x_2$ or $x_3$, generating a valid second signature requires solving the Discrete Logarithm Problem (DLP) over $\mathbb{Z}_q$, which is computationally infeasible. Thus, the forgery is rejected.

## 2. Why Two Compromised Authorities Break Security
The system relies on a 2-of-3 distributed trust model. If an adversary compromises two authorities (e.g., AS1 and AS2), they gain access to both private keys ($x_1$ and $x_2$). The adversary can now forge a malicious ticket payload, sign it using $x_1$ to generate $(R_1, s_1)$, and sign it again using $x_2$ to generate $(R_2, s_2)$. When this ticket is presented to the Service Server, it will successfully verify two distinct signatures, completely8 bypassing the security mechanism and granting unauthorized access.

## 3. Why Requiring Two Independent Schnorr Signatures Prevents a Single Compromised Authority from Forging Tickets
Requiring two independent signatures enforces a mathematical separation of privileges. A single compromised node can only produce one cryptographically valid signature using its own private key. However, because the threshold enforces a minimum of two distinct signatures, the compromised node cannot unilaterally satisfy the validation checks at the Ticket Granting Server or Service Server. By forcing the client to aggregate signatures from isolated, non-communicating nodes, the system ensures that a single point of failure is contained. The uncompromised nodes act as a mathematical defense against single-node compromise.

## 4. The Risks of Nonce Reuse in Schnorr Signatures
In our `crypto_utils.py` implementation, generating a fresh, random nonce $k \in \mathbb{Z}_q$ for every signature is critical. If an authority reuses the same nonce $k$ to sign two different messages ($m$ and $m'$), the challenge hashes $e$ and $e'$ will differ.
The two signatures would be:
$s = (k + ex) \pmod{q}$
$s' = (k + e'x) \pmod{q}$

An attacker can subtract the two equations:
$s - s' \equiv x(e - e') \pmod{q}$

Because $s, s', e$, and $e'$ are all public, the attacker can trivially compute the private key $x$:
$x \equiv (s - s')(e - e')^{-1} \pmod{q}$
Nonce reuse results in an instant, catastrophic leakage of the private key.

## 5. Impact of Key Share Leakage
If a single private key (e.g., $x_1$) is leaked, the system degrades from a 2-of-3 threshold to effectively a 1-of-2 threshold for the remaining secure nodes. While the leaked key allows the attacker to unilaterally generate one valid signature, the core security guarantee holds: the attacker still cannot forge a ticket without a second valid signature. System integrity is maintained, though the margin for error is reduced to zero.

## 6. Performance Overhead of Multi-Authority Signing
The multi-signature model introduces measurable computational and network overhead compared to classical central Kerberos. Based on our latest benchmarking (256-bit safe primes):

* **Cryptographic Overhead:** Instead of a single symmetric AES operation (~0.016ms), issuing a ticket now requires multiple modular exponentiations (computing $R = g^k \pmod{p}$). A single Schnorr sign operation currently takes ~0.30ms, and verification (requiring two exponentiations) takes ~0.54ms per signature. This is a ~30x computational penalty compared to symmetric AES purely for signature math.
* **Network Latency:** The client must execute multiple independent TCP handshakes and round-trips to different AS and TGS nodes, establishing connections sequentially or in parallel. This doubles or triples the round-trip latency compared to a classic single-server Kerberos flow.