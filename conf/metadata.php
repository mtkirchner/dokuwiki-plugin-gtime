<?php
/**
 * Configuration metadata for the DokuWiki Configuration Manager.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

$meta['provider']            = ['multichoice', '_choices' => ['ots', 'tsa']];
$meta['ots_calendar_preset'] = [
    'multichoice',
    '_choices' => [
        'https://a.pool.opentimestamps.org',
        'https://b.pool.opentimestamps.org',
        'https://a.pool.eternitywall.com',
        'https://ots.btc.catallaxy.com',
        'custom',
    ],
];
$meta['ots_calendar_url']    = ['string'];
$meta['ots_upgrade_delay']   = ['numeric', '_min' => 600];
$meta['tsa_url']             = ['string'];
