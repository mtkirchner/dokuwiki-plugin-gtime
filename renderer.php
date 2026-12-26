<?php
/**
 * DokuWiki Export Renderer component for gtime (?do=export_gtime).
 *
 * Packages the raw wiki page file (from data/pages or data/attic), its matching
 * cryptographic timestamp proof (.ots or .tsr), and a localized README.txt with
 * offline verification instructions into a downloadable ZIP archive.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

use dokuwiki\plugin\gtime\ProviderFactory;
use dokuwiki\plugin\gtime\PureZipBuilder;
use dokuwiki\plugin\gtime\Provider\TimestampProviderInterface;

if (!defined('DOKU_INC')) die();

class renderer_plugin_gtime extends Doku_Renderer
{
    public function getFormat(): string
    {
        return 'gtime';
    }

    /**
     * Instantiates the configured (or explicitly requested) timestamp provider.
     */
    private function getProvider(?string $forceType = null): TimestampProviderInterface
    {
        $type = $forceType ?? (string)$this->getConf('provider');
        return ProviderFactory::create($type, [
            'ots_calendar_preset' => $this->getConf('ots_calendar_preset'),
            'ots_calendar_url'    => $this->getConf('ots_calendar_url'),
            'tsa_url'             => $this->getConf('tsa_url'),
        ]);
    }

    /**
     * Detects which proof file (.ots or .tsr) exists on disk for the exported page.
     */
    private function detectExistingProvider(string $filePath): ?TimestampProviderInterface
    {
        $active = $this->getProvider();
        if (file_exists($filePath . $active->getFileExtension())) {
            return $active;
        }

        $fallbackType = ($active->getId() === 'ots') ? 'tsa' : 'ots';
        $fallback = $this->getProvider($fallbackType);
        if (file_exists($filePath . $fallback->getFileExtension())) {
            return $fallback;
        }

        return null;
    }

    /**
     * Builds and streams the ZIP archive directly to the client browser.
     */
    public function document_start(): void
    {
        global $INFO;

        $this->setupLocale();
        $this->info['cache'] = false;

        $pageFile = $INFO['filepath'];
        $provider = $this->detectExistingProvider($pageFile);

        if ($provider === null || !file_exists($pageFile)) {
            http_status(404);
            die('Timestamp proof file not found.');
        }

        $ext       = $provider->getFileExtension();
        $proofFile = $pageFile . $ext;
        $fileRev   = basename($pageFile);

        $details   = $provider->getProofDetails($pageFile, $proofFile);
        $readmeKey = ($provider->getId() === 'tsa') ? 'README_TSA' : 'README_OTS';
        $readmeRaw = str_replace(
            ['<DATEINAME>', '<FILENAME>'],
            [$fileRev, $fileRev],
            (string)$this->getLang($readmeKey)
        );
        $readmeText = $readmeRaw . "\n\n" . $details['cli_command'] . "\n";

        $zipName = "Timestamp_Proof_{$fileRev}.zip";

        // Clear any stray output buffers so binary ZIP headers remain intact
        while (ob_get_level() > 0) {
            ob_end_clean();
        }

        if (class_exists('ZipArchive')) {
            $tempFile = tempnam(DOKU_INC . 'data/tmp/', 'GTIME');
            $zip = new ZipArchive();
            if ($zip->open($tempFile, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
                die('Unable to create ZIP archive.');
            }
            $zip->addFile($pageFile, $fileRev);
            $zip->addFile($proofFile, $fileRev . $ext);
            $zip->addFromString('README.txt', $readmeText);
            $zip->close();

            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $zipName . '"');
            header('Content-Length: ' . filesize($tempFile));

            readfile($tempFile);
            @unlink($tempFile);
            exit;
        }

        // Pure PHP fallback when ext-zip is not enabled on the server
        $builder = new PureZipBuilder();
        $builder->addFile($pageFile, $fileRev);
        $builder->addFile($proofFile, $fileRev . $ext);
        $builder->addFromString('README.txt', $readmeText);
        $zipBinary = $builder->build();

        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="' . $zipName . '"');
        header('Content-Length: ' . strlen($zipBinary));

        echo $zipBinary;
        exit;
    }
}
