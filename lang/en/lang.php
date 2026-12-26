<?php
/**
 * English language strings for the gtime plugin.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

$lang['encoding']   = 'utf-8';
$lang['direction']  = 'ltr';

$lang['Validation_failed'] = 'Validation failed';
$lang['Status_pending']    = 'Awaiting blockchain confirmation';
$lang['Legacy_timestamp']  = 'Legacy GuardTime timestamp (.gtts) found – re-save page to create a new timestamp.';
$lang['pagesign']          = 'Timestamped at';
$lang['Verify_Button']     = 'Verify';
$lang['Details_Button']    = 'Details';
$lang['Download_Button']   = 'Download';
$lang['Registration_Time'] = 'Creation Time';
$lang['Issuer_Name']       = 'Timestamp Service';
$lang['Proof_Status']      = 'Proof Status';
$lang['Hash_Algorithm']    = 'Hash Algorithm';
$lang['Message_Hash']      = 'File SHA-256 Hash';
$lang['Timestamp_missing'] = 'The timestamp file is missing.';

// JavaScript client-side verification strings (exposed via JSINFO['plugins']['gtime'])
$lang['js']['verifying']          = 'Verifying cryptographic timestamp in browser...';
$lang['js']['error_prefix']       = 'Error: ';
$lang['js']['error_load']         = 'Failed to load timestamp data.';
$lang['js']['tsa_valid']          = 'RFC 3161 timestamp valid: File SHA-256 hash (%s…) matches the signed TSR token.';
$lang['js']['tsa_invalid']        = 'Warning: File SHA-256 hash does NOT match the TSR token!';
$lang['js']['ots_invalid']        = 'Warning: File SHA-256 hash does NOT match the .ots proof file!';
$lang['js']['ots_verified_btc']   = 'Verified! SHA-256 hash matches and is anchored in Bitcoin block #%s (%s).';
$lang['js']['ots_explorer_unavail'] = 'SHA-256 hash matches (Bitcoin block #%s), but the public block explorer could not be reached from your browser.';
$lang['js']['ots_pending']        = 'File hash matches (SHA-256). The timestamp is still awaiting final Bitcoin block confirmation.';
$lang['js']['browser_error']      = 'Browser verification error: ';

$lang['README_OTS'] = <<<EOT
================================================================================
gtime Plugin for DokuWiki – OpenTimestamps (OTS) Proof Archive
https://www.dokuwiki.org/plugin:gtime
================================================================================

CONTENTS OF THIS ARCHIVE
1. The unmodified raw DokuWiki page data file (for historic attic revisions,
   this is kept in its original .gz format – do NOT decompress before verifying!).
2. The corresponding OpenTimestamps binary proof file (.ots).
3. This instruction file (README.txt).

--------------------------------------------------------------------------------
METHOD 1: Browser Verification (No Software Installation Required)
--------------------------------------------------------------------------------
1. Open https://opentimestamps.org in any modern web browser.
2. Drop the .ots file into the verification box and select the corresponding
   wiki page data file from this archive.
3. Your browser computes the SHA-256 digest locally and verifies the Merkle
   path against the Bitcoin blockchain.

--------------------------------------------------------------------------------
METHOD 2: Manual Step-by-Step Verification Using Built-in OS Tools
--------------------------------------------------------------------------------
You can also verify file integrity using standard operating system utilities
and any public Bitcoin block explorer:

Step 1 – Compute the SHA-256 hash of the wiki page file:
  * Linux / macOS:
      sha256sum <FILENAME>
  * Windows (PowerShell):
      Get-FileHash <FILENAME> -Algorithm SHA256

Step 2 – Inspect the embedded SHA-256 hash inside the .ots header:
  Bytes 33..64 (0-indexed) of the .ots file store the exact 32-byte SHA-256
  digest of the stamped file:
  * Linux / macOS:
      xxd -p -s 33 -l 32 <FILENAME>.ots
  * Windows (PowerShell):
      ([System.BitConverter]::ToString((Get-Content <FILENAME>.ots -Encoding Byte -TotalCount 65)[33..64]) -replace '-','').ToLower()

Step 3 – Verify the Merkle path and Bitcoin block header:
  Using the official OpenTimestamps client (https://opentimestamps.org), compute
  the Merkle root without needing a local Bitcoin Core node:
      pip install opentimestamps-client
      ots --no-bitcoin verify <FILENAME>.ots -f <FILENAME>

  The client outputs a Bitcoin block height (e.g. 981603) and a 64-character
  "merkleroot". Verify this root against any public Bitcoin block explorer
  (e.g. https://mempool.space):
  1. Open https://mempool.space/block/<BLOCK_HEIGHT> and click "Details"
     (or query https://mempool.space/api/block-height/<BLOCK_HEIGHT>, copy the
     returned block hash, and open https://mempool.space/api/block/<BLOCK_HASH>).
  2. Confirm that the block's "merkle_root" matches the output from ots.

Direct verification command for this file:
EOT;

$lang['README_TSA'] = <<<EOT
================================================================================
gtime Plugin for DokuWiki – RFC 3161 TSA Proof Archive
https://www.dokuwiki.org/plugin:gtime
================================================================================

CONTENTS OF THIS ARCHIVE
1. The unmodified raw DokuWiki page data file (for historic attic revisions,
   this is kept in its original .gz format – do NOT decompress before verifying!).
2. The signed RFC 3161 TimeStampResponse token (.tsr).
3. This instruction file (README.txt).

--------------------------------------------------------------------------------
PREREQUISITES: Download TSA Public Certificates
--------------------------------------------------------------------------------
To verify the signature offline, download the public certificates of the
Time Stamping Authority (for freeTSA.org at https://freetsa.org):
  * Root CA Certificate:     https://freetsa.org/files/cacert.pem
  * TSA Signing Certificate: https://freetsa.org/files/tsa.crt

--------------------------------------------------------------------------------
METHOD 1: Verification via OpenSSL (Built-in on Linux / macOS / Git Bash)
--------------------------------------------------------------------------------
1. Inspect human-readable token details (timestamp, hash, policy):
     openssl ts -reply -in <FILENAME>.tsr -text

2. Verify cryptographic signature and certificate chain against the data file:
     openssl ts -verify -data <FILENAME> -in <FILENAME>.tsr -CAfile cacert.pem -untrusted tsa.crt

   A valid proof outputs: "Verification: OK".

--------------------------------------------------------------------------------
METHOD 2: Verification via Python (Cross-platform on Windows / Linux / macOS)
--------------------------------------------------------------------------------
If OpenSSL is not available, verify using standard Python:
     pip install rfc3161-client

One-liner verifying file SHA-256 digest, signature, and full certificate chain:

Direct verification command for this file:
EOT;
