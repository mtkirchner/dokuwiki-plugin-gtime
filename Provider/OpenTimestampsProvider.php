<?php
/**
 * OpenTimestamps (OTS) provider implementation for the gtime DokuWiki plugin.
 *
 * Written cleanly from scratch against the public OpenTimestamps binary proof
 * format and calendar HTTP API specification (https://opentimestamps.org) with
 * zero third-party code dependencies.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

namespace dokuwiki\plugin\gtime\Provider;

use dokuwiki\HTTP\DokuHTTPClient;

class OpenTimestampsProvider implements TimestampProviderInterface
{
    /** Magic header bytes defined by the OpenTimestamps v1 file format */
    private const OTS_HEADER  = "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
    private const OTS_VERSION = "\x01";
    private const OP_SHA256   = "\x08";

    /** 8-byte attestation type tags */
    private const TAG_BITCOIN = "\x05\x88\x96\x0d\x73\xd7\x19\x01";
    private const TAG_PENDING = "\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e";

    /** Public OpenTimestamps calendar pool servers used as automatic fallbacks */
    private const FALLBACK_CALENDARS = [
        'https://a.pool.opentimestamps.org',
        'https://b.pool.opentimestamps.org',
        'https://a.pool.eternitywall.com',
        'https://ots.btc.catallaxy.com',
    ];

    private string $calendarUrl;

    /**
     * Initializes the OpenTimestamps provider with the primary calendar pool URL.
     */
    public function __construct(string $calendarUrl)
    {
        $clean = rtrim(trim($calendarUrl), '/');
        if ($clean === '' || $clean === 'https://opentimestamps.org' || $clean === 'http://opentimestamps.org') {
            $clean = 'https://a.pool.opentimestamps.org';
        }
        $this->calendarUrl = $clean;
    }

    public function getId(): string
    {
        return 'ots';
    }

    public function getFileExtension(): string
    {
        return '.ots';
    }

    public function getServiceName(): string
    {
        return 'OpenTimestamps';
    }

    /**
     * Computes the SHA-256 hash of $filePath, posts the raw 32-byte digest to the
     * calendar server's /digest endpoint, and writes a valid .ots proof file.
     */
    public function stampFile(string $filePath, string $proofPath): bool
    {
        if (!file_exists($filePath)) {
            return false;
        }

        $rawHash = hash_file('sha256', $filePath, true);
        if ($rawHash === false) {
            return false;
        }

        $candidates = array_unique(array_merge([$this->calendarUrl], self::FALLBACK_CALENDARS));

        foreach ($candidates as $baseUrl) {
            $http = new DokuHTTPClient();
            $http->timeout = 15;
            $http->headers['Content-Type'] = 'application/x-www-form-urlencoded';
            $http->headers['Accept'] = 'application/vnd.opentimestamps.v1';

            $response = $http->post($baseUrl . '/digest', $rawHash);

            if ($response !== false && strlen($response) >= 10) {
                $otsBinary = self::OTS_HEADER
                    . self::OTS_VERSION
                    . self::OP_SHA256
                    . $rawHash
                    . $response;

                return file_put_contents($proofPath, $otsBinary, LOCK_EX) !== false;
            }
        }

        return false;
    }

    /**
     * Walks all Merkle branches (including 0xff forks) of a pending .ots file,
     * queries each sub-calendar's /timestamp/<commitment> endpoint, and replaces
     * pending leaves with confirmed Bitcoin block attestations.
     */
    public function upgradeProof(string $proofPath, ?string &$lastError = null): bool
    {
        if (!file_exists($proofPath)) {
            $lastError = 'Proof file missing';
            return false;
        }

        $otsData = file_get_contents($proofPath);
        if ($otsData === false) {
            $lastError = 'Cannot read proof file';
            return false;
        }

        // Already confirmed in Bitcoin
        if (strpos($otsData, self::TAG_BITCOIN) !== false) {
            return true;
        }

        $magicLen = strlen(self::OTS_HEADER);
        if (strlen($otsData) < $magicLen + 34 || substr($otsData, 0, $magicLen) !== self::OTS_HEADER) {
            $lastError = 'Invalid OTS header';
            return false;
        }

        $cursor = $magicLen;
        $this->readVarUint($otsData, $cursor);

        if (!isset($otsData[$cursor]) || $otsData[$cursor] !== self::OP_SHA256) {
            $lastError = 'Unsupported initial hash op';
            return false;
        }
        $cursor++;

        $initialDigest = substr($otsData, $cursor, 32);
        $cursor += 32;

        $upgradedAny = false;
        $branchDiag = [];
        $newBody = $this->upgradeBranch($otsData, $cursor, $initialDigest, $upgradedAny, $branchDiag);

        if ($upgradedAny && strpos($newBody, self::TAG_BITCOIN) !== false) {
            $headerPrefix = substr($otsData, 0, $cursor);
            $written = file_put_contents($proofPath, $headerPrefix . $newBody, LOCK_EX);
            if ($written === false) {
                $lastError = 'Upgraded in memory, but failed to write ' . $proofPath;
                return false;
            }
            return true;
        }

        $lastError = !empty($branchDiag) ? implode('; ', $branchDiag) : 'No upgradeable pending leaf found';
        return false;
    }

    /**
     * Recursively evaluates OTS binary opcodes and resolves pending attestations.
     */
    private function upgradeBranch(string $buf, int &$pos, string $currentHash, bool &$upgradedAny, array &$diag): string
    {
        $out = '';
        $len = strlen($buf);

        while ($pos < $len) {
            $op = $buf[$pos];
            $pos++;

            if ($op === "\xff") {
                $left = $this->upgradeBranch($buf, $pos, $currentHash, $upgradedAny, $diag);
                $out .= "\xff" . $left;
            } elseif ($op === "\x08") {
                $currentHash = hash('sha256', $currentHash, true);
                $out .= "\x08";
            } elseif ($op === "\x02") {
                $currentHash = sha1($currentHash, true);
                $out .= "\x02";
            } elseif ($op === "\x03") {
                $currentHash = hash('ripemd160', $currentHash, true);
                $out .= "\x03";
            } elseif ($op === "\xf0") {
                $argLen = $this->readVarUint($buf, $pos);
                $arg = substr($buf, $pos, $argLen);
                $pos += $argLen;
                $currentHash .= $arg;
                $out .= "\xf0" . $this->writeVarUint($argLen) . $arg;
            } elseif ($op === "\xf1") {
                $argLen = $this->readVarUint($buf, $pos);
                $arg = substr($buf, $pos, $argLen);
                $pos += $argLen;
                $currentHash = $arg . $currentHash;
                $out .= "\xf1" . $this->writeVarUint($argLen) . $arg;
            } elseif ($op === "\xf2") {
                $currentHash = strrev($currentHash);
                $out .= "\xf2";
            } elseif ($op === "\xf3") {
                $currentHash = bin2hex($currentHash);
                $out .= "\xf3";
            } elseif ($op === "\x00") {
                $tag = substr($buf, $pos, 8);
                $pos += 8;
                $payloadLen = $this->readVarUint($buf, $pos);
                $payload = substr($buf, $pos, $payloadLen);
                $pos += $payloadLen;

                if ($tag === self::TAG_PENDING) {
                    $pCursor = 0;
                    $uriLen = $this->readVarUint($payload, $pCursor);
                    $serverUrl = substr($payload, $pCursor, $uriLen);
                    if (!str_starts_with($serverUrl, 'http')) {
                        $serverUrl = $this->calendarUrl;
                    }

                    $fetchErr = '';
                    $resolved = $this->fetchCalendarUpgrade($serverUrl, $currentHash, $fetchErr);
                    if ($resolved !== null && strpos($resolved, self::TAG_BITCOIN) !== false) {
                        $upgradedAny = true;
                        $out .= $resolved;
                        return $out;
                    }
                    $diag[] = $serverUrl . ' -> ' . ($fetchErr !== '' ? $fetchErr : 'resp_len=' . strlen((string)$resolved));
                }

                $out .= "\x00" . $tag . $this->writeVarUint($payloadLen) . $payload;
                return $out;
            } else {
                $diag[] = 'Unknown op 0x' . bin2hex($op);
                $out .= $op . substr($buf, $pos);
                $pos = $len;
                return $out;
            }
        }

        return $out;
    }

    /**
     * Fetches the upgraded proof branch for a 32-byte commitment from an OTS calendar,
     * falling back to native PHP cURL if DokuHTTPClient fails.
     */
    private function fetchCalendarUpgrade(string $serverUrl, string $commitment, string &$errOut): ?string
    {
        $url = rtrim($serverUrl, '/') . '/timestamp/' . bin2hex($commitment);

        $http = new DokuHTTPClient();
        $http->timeout = 15;
        $http->headers['Accept'] = 'application/vnd.opentimestamps.v1';
        $resp = $http->get($url);

        if ($resp !== false && strlen($resp) >= 10) {
            return $resp;
        }

        $dokuErr = "DokuHTTP status={$http->status} err={$http->error}";

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_TIMEOUT        => 15,
                CURLOPT_HTTPHEADER     => ['Accept: application/vnd.opentimestamps.v1'],
            ]);
            $curlResp = curl_exec($ch);
            $curlCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $curlErr  = curl_error($ch);
            curl_close($ch);

            if ($curlResp !== false && $curlCode === 200 && strlen($curlResp) >= 10) {
                return $curlResp;
            }
            $errOut = "{$dokuErr}; cURL status={$curlCode} err={$curlErr}";
            return null;
        }

        $errOut = $dokuErr;
        return null;
    }

    /**
     * Reads an unsigned base-128 variable-length integer (varuint).
     */
    private function readVarUint(string $buf, int &$pos): int
    {
        $value = 0;
        $shift = 0;
        $len = strlen($buf);
        while ($pos < $len) {
            $b = ord($buf[$pos]);
            $pos++;
            $value |= ($b & 0x7f) << $shift;
            if (($b & 0x80) === 0) {
                break;
            }
            $shift += 7;
        }
        return $value;
    }

    /**
     * Encodes an unsigned integer into base-128 variable-length format (varuint).
     */
    private function writeVarUint(int $value): string
    {
        $out = '';
        do {
            $byte = $value & 0x7f;
            $value >>= 7;
            if ($value !== 0) {
                $byte |= 0x80;
            }
            $out .= chr($byte);
        } while ($value !== 0);
        return $out;
    }

    /**
     * Extracts status, SHA-256 digest comparison, and CLI instructions for an .ots file.
     */
    public function getProofDetails(string $filePath, string $proofPath): array
    {
        $fileHash = file_exists($filePath) ? (string)hash_file('sha256', $filePath) : '-';
        $otsData = file_exists($proofPath) ? (string)file_get_contents($proofPath) : '';
        $mtime = file_exists($proofPath) ? date('Y-m-d H:i:s', (int)filemtime($proofPath)) : '-';

        $isComplete = ($otsData !== '' && strpos($otsData, self::TAG_BITCOIN) !== false);

        $headerOffset = strlen(self::OTS_HEADER) + 2;
        $storedHash = (strlen($otsData) >= $headerOffset + 32)
            ? bin2hex(substr($otsData, $headerOffset, 32))
            : '';

        $hashMatches = ($storedHash !== '' && hash_equals($storedHash, $fileHash));

        $status = 'valid';
        if (!$hashMatches) {
            $status = 'invalid';
        } elseif (!$isComplete) {
            $status = 'pending';
        }

        $baseName = basename($filePath);

        return [
            'status'          => $status,
            'registered_time' => $mtime,
            'hash_algorithm'  => 'SHA-256',
            'file_hash'       => $fileHash,
            'proof_info'      => $isComplete ? 'Bitcoin Blockchain Attestation' : 'Pending Calendar Attestation',
            'cli_command'     => "ots --no-bitcoin verify {$baseName}.ots -f {$baseName}",
            'is_complete'     => $isComplete,
        ];
    }
}
