<?php
/**
 * Factory for instantiating configured timestamping providers.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

namespace dokuwiki\plugin\gtime;

use dokuwiki\plugin\gtime\Provider\OpenTimestampsProvider;
use dokuwiki\plugin\gtime\Provider\Rfc3161TsaProvider;
use dokuwiki\plugin\gtime\Provider\TimestampProviderInterface;

class ProviderFactory
{
    /**
     * Creates and configures the requested TimestampProviderInterface implementation.
     *
     * @param string $type Provider key ('ots' or 'tsa')
     * @param array  $conf Plugin configuration values from DokuWiki
     */
    public static function create(string $type, array $conf): TimestampProviderInterface
    {
        if ($type === 'tsa') {
            $tsaUrl = trim((string)($conf['tsa_url'] ?? 'https://freetsa.org/tsr'));
            if ($tsaUrl === '') {
                $tsaUrl = 'https://freetsa.org/tsr';
            }
            return new Rfc3161TsaProvider($tsaUrl);
        }

        $preset = trim((string)($conf['ots_calendar_preset'] ?? ''));
        $custom = trim((string)($conf['ots_calendar_url'] ?? ''));
        $calendarUrl = ($preset !== '' && $preset !== 'custom') ? $preset : $custom;

        return new OpenTimestampsProvider($calendarUrl);
    }
}
