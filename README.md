# gtime – Cryptographic Timestamping Plugin for DokuWiki

**gtime** automatically creates cryptographic timestamps for every DokuWiki page and every historic attic revision whenever content is saved. Only the **SHA-256 fingerprint** of the file is transmitted to the timestamping service—your wiki text never leaves your server.

## Supported Timestamping Backends

1. **OpenTimestamps (`ots` – Default):**
   - Aggregates SHA-256 hashes into a Merkle tree (linked timestamping) and anchors them in the Bitcoin blockchain.
   - Issues an immediate pending calendar receipt and automatically upgrades it via DokuWiki's background indexer (and on-demand upon viewing/verifying) once confirmed in a Bitcoin block (~1–2 hours).
2. **RFC 3161 TSA (`tsa`):**
   - Requests an X.509/CMS-signed timestamp token (`TimeStampResp`) immediately upon saving using pure PHP ASN.1 DER encoding (no `shell_exec` required).
   - Preconfigured for [freeTSA.org](https://freetsa.org/), compatible with any RFC 3161 compliant Time Stamping Authority.

---

## Manual Offline Verification (Using Built-in Tools)

Clicking **Download** on any timestamped wiki page exports a self-contained ZIP archive containing:
- The raw page file (`<page>.txt` or `<page>.<rev>.txt.gz` for attic revisions — **do not decompress `.gz` files before verifying!**),
- The cryptographic proof file (`.ots` or `.tsr`),
- A localized `README.txt` with tailored verification commands.

### 1. Verifying OpenTimestamps (`.ots`)

#### A. Browser Verification (Zero Installation)
1. Open [opentimestamps.org](https://opentimestamps.org/) in any web browser.
2. Drop the `.ots` file into the verification box and select the corresponding wiki page file.

#### B. Step-by-Step Verification with Built-in OS Tools & Block Explorer
1. **Verify the file's SHA-256 hash** against bytes `33..64` of the `.ots` header:
   - **Linux / macOS:**
     ```bash
     sha256sum page.txt
     xxd -p -s 33 -l 32 page.txt.ots
     ```
   - **Windows (PowerShell):**
     ```powershell
     Get-FileHash page.txt -Algorithm SHA256
     ([System.BitConverter]::ToString((Get-Content page.txt.ots -Encoding Byte -TotalCount 65)[33..64]) -replace '-','').ToLower()
     ```
2. **Compute the Bitcoin Merkle Root** using the official OpenTimestamps client (without needing a local Bitcoin Core node):
   ```bash
   pip install opentimestamps-client
   ots --no-bitcoin verify page.txt.ots -f page.txt
   ```
   The tool outputs a Bitcoin block number (e.g. `981603`) and a 64-character `merkleroot`.
3. **Cross-check the Merkle Root in any public Bitcoin Block Explorer** (e.g. [Mempool.space](https://mempool.space/)):
   - Open `https://mempool.space/block/<BLOCK_HEIGHT>` and click **Details** to inspect **Merkle Root**, or query the REST API directly:
     1. `https://mempool.space/api/block-height/<BLOCK_HEIGHT>` → returns `<BLOCK_HASH>`
     2. `https://mempool.space/api/block/<BLOCK_HASH>` → compare `"merkle_root"` with the `ots` output.

### 2. Verifying RFC 3161 TSA (`.tsr`)

Download the current root and signing certificates from [freeTSA.org](https://freetsa.org/) (`cacert.pem` and `tsa.crt`):

#### A. Using OpenSSL (Built-in on Linux / macOS / Git Bash)
```bash
# Inspect token timestamp and metadata
openssl ts -reply -in page.txt.tsr -text

# Verify signature and certificate chain against the data file
openssl ts -verify -data page.txt -in page.txt.tsr -CAfile cacert.pem -untrusted tsa.crt
```

#### B. Using Python (`rfc3161-client`)
```bash
pip install rfc3161-client
python -c "import hashlib; from pathlib import Path; from cryptography.x509 import load_pem_x509_certificate as load; from rfc3161_client import decode_timestamp_response; from rfc3161_client.verify import VerifierBuilder; tsr = decode_timestamp_response(Path('page.txt.tsr').read_bytes()); digest = hashlib.sha256(Path('page.txt').read_bytes()).digest(); VerifierBuilder().add_root_certificate(load(Path('cacert.pem').read_bytes())).add_intermediate_certificate(load(Path('tsa.crt').read_bytes())).build().verify(tsr, digest); print('OK:', tsr.tst_info.gen_time)"
```

---

## License & Attribution

Copyright (C) Michael Kirchner <michael@hirnreck.de>  
Licensed under the **Apache License, Version 2.0**.

All components (OpenTimestamps binary/HTTP client, RFC 3161 ASN.1 DER encoder/decoder, pure PHP ZIP builder, and WebCrypto browser verifier) were written cleanly from scratch against public specifications with zero third-party code dependencies.
