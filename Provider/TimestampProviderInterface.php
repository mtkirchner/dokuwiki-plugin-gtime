<?php
/**
 * Contract for cryptographic timestamping providers in the gtime DokuWiki plugin.
 *
 * Designed from scratch to decouple DokuWiki hooks and ZIP export rendering from
 * specific timestamping protocols (such as OpenTimestamps or RFC 3161 TSA).
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

namespace dokuwiki\plugin\gtime\Provider;

interface TimestampProviderInterface
{
    /**
     * Returns the unique internal provider identifier (e.g. 'ots', 'tsa').
     */
    public function getId(): string;

    /**
     * Returns the proof file extension including leading dot (e.g. '.ots', '.tsr').
     */
    public function getFileExtension(): string;

    /**
     * Returns the human-readable service name displayed in the wiki footer widget.
     */
    public function getServiceName(): string;

    /**
     * Computes the cryptographic hash of $filePath, requests a timestamp from the
     * configured service, and writes the binary proof to $proofPath.
     */
    public function stampFile(string $filePath, string $proofPath): bool;

    /**
     * Attempts to upgrade an incomplete/pending proof (such as an unconfirmed OTS
     * calendar receipt) into its final anchored form. Returns true when complete.
     */
    public function upgradeProof(string $proofPath): bool;

    /**
     * Extracts metadata and verification status from an existing proof file for
     * display in the wiki details table and ZIP README generation.
     *
     * @return array{
     *   status: string,
     *   registered_time: string,
     *   hash_algorithm: string,
     *   file_hash: string,
     *   proof_info: string,
     *   cli_command: string,
     *   is_complete: bool
     * }
     */
    public function getProofDetails(string $filePath, string $proofPath): array;
}
