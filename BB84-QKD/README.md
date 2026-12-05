# BB84-QKD

**A Python command-line research simulator for BB84 quantum key distribution and authenticated encryption.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Version](https://img.shields.io/badge/version-5.0-blue)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

## Overview

BB84-QKD combines a classical statistical model of the BB84 protocol with AES-256-GCM authenticated encryption and a password-protected local key vault. It is designed for learning quantum cryptography, exploring simulated channel conditions, and demonstrating key management.

**This is not physical QKD or a security-certified communication system. Do not use it to protect real sensitive data.**

## Features

- BB84 preparation, measurement, basis sifting and random error sampling.
- Configurable intercept-resend, channel noise, fiber loss, detector efficiency and dark counts.
- QBER estimation, parity reconciliation, key verification and Toeplitz privacy amplification.
- Estimated secret-bit budget and session rejection checks.
- AES-256-GCM encryption with a fresh 96-bit nonce and 128-bit authentication tag.
- Separate hexadecimal ciphertext, key and nonce output.
- SQLite key vault with Scrypt password derivation and authenticated key wrapping.
- Unique key IDs, UTC creation and consumption timestamps, and single-use decryption within the vault.
- Reproducible simulation experiments and 16 automated tests.
- CLI-only Python implementation; no HTML or Qiskit dependency.

## Installation

Requires Python 3.10 or newer. Clone or download this repository and open a terminal in the directory containing `bb84.py`.

```bash
python -m venv .venv
```

Activate the environment on Linux/macOS:

```bash
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies and inspect the CLI:

```bash
python -m pip install -r requirements.txt
python bb84.py --help
```

The dependency is pinned to `cryptography==46.0.4`. Review dependency updates before future releases. Use `python3` instead of `python` if required by your system.

## Quick start

### Encrypt

```bash
python bb84.py encrypt "Hello BB84"
```

Enter and confirm a vault password (minimum seven characters; a longer unique password is strongly recommended). To avoid placing plaintext in shell history, omit the message and enter it at the hidden prompt:

```bash
python bb84.py encrypt
```

The command prints five fields (placeholders below, not actual cryptographic values):

```text
Ciphertext: <hexadecimal ciphertext and authentication tag>
Key: <64 hexadecimal characters>
Nonce: <24 hexadecimal characters>
Key ID: <32 hexadecimal characters>
Created UTC: <UTC timestamp>
```

### Decrypt

Use the actual ciphertext, key and nonce printed by encryption, together with the same vault and password:

```bash
python bb84.py decrypt "CIPHERTEXT_HEX" "KEY_HEX" "NONCE_HEX"
```

Expected output for the example: `Plaintext: Hello BB84`.

A second successful-decryption attempt through the same unchanged vault is rejected with `Error: Message already decrypted; key consumed`. Incorrect passwords, keys or modified ciphertext do not consume the key. Legacy `bb84v1` tokens are also accepted if their corresponding vault record exists.

### View key metadata

```bash
python bb84.py keys
```

This lists key IDs, nonces, timestamps and availability status as JSON, without revealing stored secret keys. It does not require a password. Key ID alone cannot recover plaintext; ciphertext is not stored in the database.

### Run a simulation

```bash
python bb84.py demo --explain
python bb84.py demo --eve
python bb84.py demo --seed 42 --intercept-rate 0.1
```

## Command reference

| Command | Purpose |
| --- | --- |
| `demo` | Simulate BB84 and report public session statistics. |
| `encrypt [message]` | Generate a simulated key, encrypt and store the wrapped key. |
| `decrypt ciphertext [key] [nonce]` | Decrypt hex values or a legacy token using the vault. |
| `keys` | List vault metadata. |
| `--help` | Display global or subcommand help. |

### Simulation options (`demo`)

| Option | Default | Description |
| --- | --- | --- |
| `-n`, `--num-qubits` | 12000 | Simulated qubits; 1–200000. |
| `--eve` | Off | Enable full intercept-resend. |
| `--intercept-rate` | Unset | Interception fraction; overrides `--eve` when supplied. |
| `--noise` | 0 | Channel depolarization parameter. |
| `--distance-km` | 0 | Fiber distance in km. |
| `--pns-rate` | 0 | Hypothetical tagged-pulse leakage fraction. |
| `--detector-efficiency` | 1 | Photon detection probability. |
| `--dark-count` | 0 | False detection probability when a photon is not detected. |
| `--seed` | Unset | Reproduce statistical experiments, not extracted keys. |
| `--message` | Hello BB84 | Local AES round-trip demonstration message. |
| `--explain` | Off | Print simulation disclaimer. |

Probability parameters range from 0 to 1. Rejected demo sessions return exit status 1. Seeded sessions cannot generate keys for the AES demonstration.

### Vault options

`encrypt` also accepts `-n` / `--num-qubits`. All three vault commands accept `--vault PATH`:

```bash
python bb84.py encrypt "Example" -n 20000 --vault experiment.sqlite3
python bb84.py keys --vault experiment.sqlite3
python bb84.py decrypt "CIPHERTEXT_HEX" "KEY_HEX" "NONCE_HEX" --vault experiment.sqlite3
```

## Architecture

```mermaid
flowchart TD
    A[Simulated Alice and Bob] --> B[Measurement and basis sifting]
    B --> C[QBER estimation]
    C --> D{Simulation checks pass?}
    D -- No --> E[Reject session]
    D -- Yes --> F[Reconciliation and key verification]
    F --> G[Entropy budget and Toeplitz hashing]
    G --> H[256-bit demonstration key]
    H --> I[AES-256-GCM encryption]
    I --> J[Hex ciphertext, key and nonce output]
    H --> K[Password-protected key vault]
    J --> L[Authenticated decryption]
    K --> L
    L --> M[Consume key and return plaintext]
```

Reconciliation, verification or entropy checks can also reject a session.

## Key vault

Default database: `~/.bb84-qkd/keys.sqlite3`.

| Field | Purpose |
| --- | --- |
| `id` | Random 128-bit key identifier. |
| `created_utc` | Key record creation time. |
| `nonce` | 96-bit message nonce. |
| `salt` | Random Scrypt salt. |
| `wrap_nonce` | Separate key wrapping nonce. |
| `wrapped_key` | AES-GCM-encrypted secret key. |
| `consumed_utc` | Successful decryption timestamp. |

Scrypt derives a 32-byte wrapping key using N=32768, r=8, p=1. Key ID, creation timestamp and message nonce are authenticated associated data. SQLite serializes consumption with a write transaction; the wrapped key, salt and wrapping nonce are cleared on successful authentication before plaintext is returned. Passwords protect individual records, not the entire database. Metadata is public and there is no password recovery.

## Project structure

```text
BB84-QKD-Project/
├── bb84.py
├── README.md
├── requirements.txt
├── bb84_qkd/
│   ├── __main__.py
│   ├── cli.py
│   ├── crypto.py
│   ├── keystore.py
│   ├── protocol.py
│   ├── quantum.py
│   └── reporting.py
└── tests/
    ├── test_keystore.py
    └── test_simulator.py
```

## Testing

```bash
python -m unittest discover -s tests -v
```

Tests cover ideal BB84, eavesdropping, noise, loss, sample and parameter bounds, Toeplitz hashing, tagged leakage, AES tamper detection, vault round trips, nonce freshness, concurrent consumption and minimum password length.

## Scientific assumptions and limitations

- Measurement probabilities are sampled classically, not executed on physical quantum hardware. Fiber attenuation is modeled at 0.2 dB/km.
- Randomly sampled bits are discarded. The QBER bound uses a Hoeffding-style population bound; its interpretation as a phase-error estimate is an educational assumption. The default threshold is 11% and statistical parameter is 1e-6.
- Fixed-pass parity reconciliation is not full CASCADE. The model has access to both parties' data; it lacks a distributed authenticated classical channel.
- The secret-bit estimate accounts for entropy, reconciliation and verification leakage, tagged bits and a heuristic margin. It is not a composable finite-key security proof.
- Tagged-pulse leakage is not a physical PNS attack or decoy-state model.

## Security considerations

- The CLI deliberately prints the raw AES key. Anyone with a copied key and associated metadata can bypass the application's single-use restriction. Command-line arguments may be logged or saved in shell history.
- AES-GCM nonces protect against nonce reuse under the same key; they do not enforce one-time decryption. That policy depends on an unchanged local vault.
- Copied or restored databases, privileged access and modified code can bypass the consumption policy. A crash after consumption but before output can make a message unrecoverable.
- SQLite secure deletion does not guarantee forensic erasure from storage, backups or memory. Windows relies on filesystem permissions; POSIX database permissions are restricted.
- Seven characters is only the minimum password length, not a security recommendation.
- No independent audit, physical hardware validation or production security certification has been performed.

## Future development

Potential extensions include key-ID-based retrieval, file encryption, authenticated independent endpoints, rigorous finite-key analysis, optical hardware integration and independent security validation. These are not implemented in this project.


