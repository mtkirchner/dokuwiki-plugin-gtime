<?php
/**
 * RFC 3161 Time Stamping Authority (TSA) provider implementation for gtime.
 *
 * Written cleanly from scratch against the IETF RFC 3161 Time-Stamp Protocol
 * specification using pure PHP ASN.1 DER encoding/decoding (no shell_exec or
 * OpenSSL CLI binary required on the server).
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

namespace dokuwiki\plugin\gtime\Provider;

use dokuwiki\HTTP\DokuHTTPClient;

class Rfc3161TsaProvider implements TimestampProviderInterface
{
    /** DER-encoded OID for SHA-256 (2.16.840.1.101.3.4.2.1) */
    private const OID_SHA256 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";

    private string $tsaUrl;

    /**
     * Initializes the RFC 3161 TSA provider with the server endpoint URL.
     */
    public function __construct(string $tsaUrl)
    {
        $this->tsaUrl = trim($tsaUrl);
    }

    public function getId(): string
    {
        return 'tsa';
    }

    public function getFileExtension(): string
    {
        return '.tsr';
    }

    public function getServiceName(): string
    {
        return 'RFC 3161 TSA';
    }

    /**
     * Builds an ASN.1 DER TimeStampReq containing the file's SHA-256 hash,
     * a random 64-bit nonce, and certReq=TRUE, sends it via HTTP POST, and
     * saves the signed TimeStampResp (.tsr) to disk.
     */
    public function stampFile(string $filePath, string $proofPath): bool
    {
        if (!file_exists($filePath) || $this->tsaUrl === '') {
            return false;
        }

        $rawHash = hash_file('sha256', $filePath, true);
        if ($rawHash === false) {
            return false;
        }

        $tsq = $this->buildTimeStampRequest($rawHash);

        $http = new DokuHTTPClient();
        $http->timeout = 15;
        $http->headers['Content-Type'] = 'application/timestamp-query';
        $http->headers['Accept'] = 'application/timestamp-reply';

        $tsr = $http->post($this->tsaUrl, $tsq);
        if ($tsr === false || strlen($tsr) < 20) {
            return false;
        }

        // Verify PKIStatus is granted (0) or grantedWithMods (1)
        if ($this->extractPkiStatus($tsr) > 1) {
            return false;
        }

        return file_put_contents($proofPath, $tsr, LOCK_EX) !== false;
    }

    /**
     * RFC 3161 timestamps are issued synchronously and require no background upgrade.
     */
    public function upgradeProof(string $proofPath): bool
    {
        return file_exists($proofPath);
    }

    /**
     * Builds a DER-encoded RFC 3161 TimeStampReq structure:
     * SEQUENCE { version INTEGER(1), messageImprint, nonce INTEGER, certReq BOOLEAN(TRUE) }
     */
    private function buildTimeStampRequest(string $sha256Raw): string
    {
        $version = "\x02\x01\x01";

        // AlgorithmIdentifier: SEQUENCE { OID sha256, NULL }
        $algId = $this->derSequence(self::OID_SHA256 . "\x05\x00");

        // MessageImprint: SEQUENCE { hashAlgorithm, hashedMessage OCTET STRING }
        $octetHash = "\x04" . $this->derLength(strlen($sha256Raw)) . $sha256Raw;
        $messageImprint = $this->derSequence($algId . $octetHash);

        // Positive 64-bit random nonce INTEGER
        $nonceBytes = random_bytes(8);
        $nonceBytes[0] = chr(ord($nonceBytes[0]) & 0x7f);
        $nonce = "\x02" . $this->derLength(strlen($nonceBytes)) . $nonceBytes;

        // certReq = TRUE (request TSA signing certificate chain in response)
        $certReq = "\x01\x01\xff";

        return $this->derSequence($version . $messageImprint . $nonce . $certReq);
    }

    private function derSequence(string $content): string
    {
        return "\x30" . $this->derLength(strlen($content)) . $content;
    }

    private function derLength(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $bytes = '';
        while ($len > 0) {
            $bytes = chr($len & 0xff) . $bytes;
            $len >>= 8;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    /**
     * Extracts the top-level PKIStatus integer from a DER TimeStampResp.
     */
    private function extractPkiStatus(string $tsr): int
    {
        if (preg_match('/\x30[\x80-\xff]?[\x00-\xff]{1,4}\x30[\x80-\xff]?[\x00-\xff]{1,4}\x02\x01([\x00-\x05])/', $tsr, $m)) {
            return ord($m[1]);
        }
        return 99;
    }

    /**
     * Extracts the embedded ASN.1 GeneralizedTime (YYYYMMDDHHMMSSZ) from TSTInfo.
     */
    private function extractGenTime(string $tsr): ?string
    {
        if (preg_match('/\x18\x0f(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z/', $tsr, $m)) {
            return "{$m[1]}-{$m[2]}-{$m[3]} {$m[4]}:{$m[5]}:{$m[6]} UTC";
        }
        return null;
    }

    /**
     * Verifies that the raw SHA-256 digest is present inside the signed .tsr token
     * and formats metadata + CLI commands for display and ZIP export.
     */
    public function getProofDetails(string $filePath, string $proofPath): array
    {
        $fileHash = file_exists($filePath) ? (string)hash_file('sha256', $filePath) : '-';
        $rawHash  = file_exists($filePath) ? hash_file('sha256', $filePath, true) : '';
        $tsrData  = file_exists($proofPath) ? (string)file_get_contents($proofPath) : '';

        $genTime = $this->extractGenTime($tsrData);
        $mtime   = $genTime ?? (file_exists($proofPath) ? date('Y-m-d H:i:s', (int)filemtime($proofPath)) : '-');

        $hashMatches = ($rawHash !== '' && $tsrData !== '' && strpos($tsrData, $rawHash) !== false);
        $baseName    = basename($filePath);

        $pythonCmd = "python -c \"import hashlib; from pathlib import Path; from cryptography.x509 import load_pem_x509_certificate as load; from rfc3161_client import decode_timestamp_response; from rfc3161_client.verify import VerifierBuilder; tsr = decode_timestamp_response(Path('{$baseName}.tsr').read_bytes()); digest = hashlib.sha256(Path('{$baseName}').read_bytes()).digest(); VerifierBuilder().add_root_certificate(load(Path('cacert.pem').read_bytes())).add_intermediate_certificate(load(Path('tsa.crt').read_bytes())).build().verify(tsr, digest); print('OK:', tsr.tst_info.gen_time)\"";

        $cliCommands = "OpenSSL: openssl ts -verify -data {$baseName} -in {$baseName}.tsr -CAfile cacert.pem -untrusted tsa.crt\n"
            . "Python:  {$pythonCmd}";

        return [
            'status'          => $hashMatches ? 'valid' : 'invalid',
            'registered_time' => $mtime,
            'hash_algorithm'  => 'SHA-256',
            'file_hash'       => $fileHash,
            'proof_info'      => 'RFC 3161 Signed TimeStampToken (' . $this->tsaUrl . ')',
            'cli_command'     => $cliCommands,
            'is_complete'     => true,
        ];
    }
}
