<?php
/**
 * DokuWiki Action Plugin component for gtime.
 *
 * Hooks into page writes (pages & attic), page rendering, background indexer
 * tasks, and AJAX requests to create, upgrade, display, and verify timestamps.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\gtime\ProviderFactory;
use dokuwiki\plugin\gtime\Provider\OpenTimestampsProvider;
use dokuwiki\plugin\gtime\Provider\TimestampProviderInterface;

if (!defined('DOKU_INC')) die();

class action_plugin_gtime_timestamp extends ActionPlugin
{
    /** Persistent JSON queue tracking pending OTS proof files for background upgrade */
    private const QUEUE_FILE = DOKU_INC . 'data/tmp/gtime_pending_queue.json';

    /**
     * Registers DokuWiki event hooks for saving, rendering, background tasks, and AJAX.
     */
    public function register(EventHandler $controller): void
    {
        $controller->register_hook('IO_WIKIPAGE_WRITE', 'AFTER', $this, 'handleWikiPageWrite');
        $controller->register_hook('TPL_ACT_RENDER', 'AFTER', $this, 'handleTplActRender');
        $controller->register_hook('INDEXER_TASKS_RUN', 'AFTER', $this, 'handleIndexerTasksRun');
        $controller->register_hook('AJAX_CALL_UNKNOWN', 'BEFORE', $this, 'handleAjaxVerifyData');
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
     * Detects which proof file (.ots or .tsr) exists on disk for a given page file.
     * Ensures historic pages stamped with one backend remain verifiable after switching.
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
     * Triggered whenever DokuWiki writes a page file (in data/pages or data/attic).
     * Creates a new timestamp proof or removes the proof when a page is deleted.
     */
    public function handleWikiPageWrite(Event $event, $param): void
    {
        $data     = $event->data;
        $filePath = $data[0][0];
        $content  = $data[0][1];

        $provider  = $this->getProvider();
        $proofPath = $filePath . $provider->getFileExtension();

        if ($content === '') {
            if (file_exists($proofPath)) {
                @unlink($proofPath);
            }
            return;
        }

        if ($provider->stampFile($filePath, $proofPath) && $provider->getId() === 'ots') {
            $this->enqueuePendingProof($proofPath);
        }
    }

    /**
     * Background task executed by DokuWiki's indexer to upgrade pending .ots proofs
     * once the configured delay has elapsed.
     */
    public function handleIndexerTasksRun(Event $event, $param): void
    {
        if (!file_exists(self::QUEUE_FILE)) {
            return;
        }

        $queue = json_decode((string)file_get_contents(self::QUEUE_FILE), true);
        if (!is_array($queue) || empty($queue)) {
            return;
        }

        $otsProvider = $this->getProvider('ots');
        $delay       = (int)$this->getConf('ots_upgrade_delay');
        $now         = time();
        $updated     = false;

        foreach ($queue as $proofPath => $createdAt) {
            if (!file_exists($proofPath)) {
                unset($queue[$proofPath]);
                $updated = true;
                continue;
            }

            if (($now - (int)$createdAt) < $delay) {
                continue;
            }

            if ($otsProvider->upgradeProof($proofPath)) {
                unset($queue[$proofPath]);
                $updated = true;
            }

            $event->stopPropagation();
            $event->preventDefault();
            break;
        }

        if ($updated) {
            file_put_contents(self::QUEUE_FILE, json_encode($queue, JSON_PRETTY_PRINT), LOCK_EX);
        }
    }

    /**
     * Appends a newly created pending .ots file path to the background upgrade queue.
     */
    private function enqueuePendingProof(string $proofPath): void
    {
        $queue = [];
        if (file_exists(self::QUEUE_FILE)) {
            $decoded = json_decode((string)file_get_contents(self::QUEUE_FILE), true);
            if (is_array($decoded)) {
                $queue = $decoded;
            }
        }
        $queue[$proofPath] = time();
        file_put_contents(self::QUEUE_FILE, json_encode($queue, JSON_PRETTY_PRINT), LOCK_EX);
    }

    /**
     * AJAX endpoint (call=plugin_gtime_verify_data) serving Base64-encoded raw page
     * and proof bytes to the browser for client-side WebCrypto verification.
     */
    public function handleAjaxVerifyData(Event $event, $param): void
    {
        if ($event->data !== 'plugin_gtime_verify_data') {
            return;
        }

        $event->stopPropagation();
        $event->preventDefault();

        global $INPUT;
        header('Content-Type: application/json; charset=utf-8');

        $pageId = cleanID($INPUT->str('id'));
        $rev    = $INPUT->int('rev', 0);

        if ($pageId === '' || auth_quickaclcheck($pageId) < AUTH_READ) {
            echo json_encode(['ok' => false, 'error' => 'Access denied or invalid page ID.']);
            return;
        }

        $filePath = ($rev > 0) ? wikiFN($pageId, $rev) : wikiFN($pageId);
        $provider = $this->detectExistingProvider($filePath);

        if ($provider === null || !file_exists($filePath)) {
            echo json_encode(['ok' => false, 'error' => 'Proof file not found on server.']);
            return;
        }

        $proofPath = $filePath . $provider->getFileExtension();

        if ($provider instanceof OpenTimestampsProvider) {
            $provider->upgradeProof($proofPath);
        }

        echo json_encode([
            'ok'        => true,
            'provider'  => $provider->getId(),
            'filename'  => basename($filePath),
            'page_b64'  => base64_encode((string)file_get_contents($filePath)),
            'proof_b64' => base64_encode((string)file_get_contents($proofPath)),
        ]);
    }

    /**
     * Renders the timestamp status bar, action buttons ("Verify", "Details", "Download"),
     * and collapsible metadata table below the wiki page content.
     */
    public function handleTplActRender(Event $event, $param): void
    {
        global $ID, $REV, $INFO, $ACT;

        if ($ACT !== 'show' || empty($INFO['exists'])) {
            return;
        }

        $this->setupLocale();
        $filePath = $INFO['filepath'];
        $provider = $this->detectExistingProvider($filePath);

        if ($provider === null) {
            $legacyPath = $filePath . '.gtts';
            $msg = file_exists($legacyPath)
                ? $this->getLang('Legacy_timestamp')
                : $this->getLang('Timestamp_missing');

            echo '<div class="guardtime_timestamp"><div class="guardtime_timestamp_summary">'
                . '<span class="guardtime_timestamp_invalid">' . hsc($msg) . '</span>'
                . '<div class="clear"></div></div></div>';
            return;
        }

        $proofPath = $filePath . $provider->getFileExtension();
        $details   = $provider->getProofDetails($filePath, $proofPath);

        // Opportunistic on-demand upgrade if an OTS proof is older than 1 hour
        if ($provider instanceof OpenTimestampsProvider && !$details['is_complete'] && file_exists($proofPath)) {
            if ((time() - (int)filemtime($proofPath)) >= 3600) {
                if ($provider->upgradeProof($proofPath)) {
                    $details = $provider->getProofDetails($filePath, $proofPath);
                }
            }
        }

        $statusHtml = '';
        if ($details['status'] === 'invalid') {
            $statusHtml = '<span class="guardtime_timestamp_invalid">' . hsc($this->getLang('Validation_failed')) . '</span> ';
        } elseif ($details['status'] === 'pending') {
            $statusHtml = '<span class="guardtime_timestamp_pending">' . hsc($this->getLang('Status_pending')) . '</span> ';
        }

        $downloadParams = $REV ? ['rev' => $REV, 'purge' => 'true'] : ['purge' => 'true'];
        $downloadLink   = exportlink($ID, 'gtime', $downloadParams);

        echo '<div class="guardtime_timestamp" id="gtime-widget" '
            . 'data-page-id="' . hsc($ID) . '" '
            . 'data-rev="' . hsc((string)$REV) . '" '
            . 'data-provider="' . hsc($provider->getId()) . '">';

        echo '<div class="guardtime_timestamp_summary">';
        echo '<strong>' . hsc($provider->getServiceName()) . '</strong> ';
        echo '<span class="gtime_actions">' . $statusHtml
            . hsc($this->getLang('pagesign')) . ' ' . hsc($details['registered_time']) . ' '
            . '<a href="#" onclick="gtimeVerifyNow(); return false;" class="guardtime_timestamp_buttons">'
            . hsc($this->getLang('Verify_Button')) . '</a> '
            . '<a href="#" onclick="toggel_GT_Details(); return false;" class="guardtime_timestamp_buttons">'
            . hsc($this->getLang('Details_Button')) . '</a> '
            . '<a href="' . $downloadLink . '" class="guardtime_timestamp_buttons">'
            . hsc($this->getLang('Download_Button')) . '</a>'
            . '</span>';
        echo '<div class="clear"></div></div>';

        echo '<div id="gtime-verify-result" class="gtime_verify_result" style="display: none;"></div>';

        echo '<div class="guardtime_timestamp_details" id="guardtime_timestamp_details" style="display: none;">';
        echo '<table class="guardtime_details"><tbody>';
        echo '<tr><td>' . hsc($this->getLang('Registration_Time')) . '</td><td>' . hsc($details['registered_time']) . '</td></tr>';
        echo '<tr><td>' . hsc($this->getLang('Issuer_Name')) . '</td><td>' . hsc($provider->getServiceName()) . '</td></tr>';
        echo '<tr><td>' . hsc($this->getLang('Proof_Status')) . '</td><td>' . hsc($details['proof_info']) . '</td></tr>';
        echo '<tr><td>' . hsc($this->getLang('Hash_Algorithm')) . '</td><td>' . hsc($details['hash_algorithm']) . '</td></tr>';
        echo '<tr><td>' . hsc($this->getLang('Message_Hash')) . '</td><td><code>' . hsc($details['file_hash']) . '</code></td></tr>';
        echo '<tr><td>CLI Verify</td><td><pre style="margin:0;white-space:pre-wrap;">' . hsc($details['cli_command']) . '</pre></td></tr>';
        echo '</tbody></table></div>';
        echo '</div>';
    }
}
