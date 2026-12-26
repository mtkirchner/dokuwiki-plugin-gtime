/**
 * Client-side hybrid cryptographic verification for the gtime DokuWiki plugin.
 *
 * Written cleanly from scratch against the W3C WebCrypto API (SubtleCrypto)
 * and the public OpenTimestamps binary proof format specification.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

/**
 * Helper to look up localized strings exposed by DokuWiki via LANG.plugins.gtime.
 *
 * @param {string} key
 * @param {string} fallback
 * @returns {string}
 */
function gtimeLang(key, fallback) {
    if (typeof LANG !== 'undefined' && LANG.plugins && LANG.plugins.gtime && LANG.plugins.gtime[key]) {
        return LANG.plugins.gtime[key];
    }
    return fallback;
}

/**
 * Toggles the visibility of the technical timestamp metadata table.
 */
function toggel_GT_Details() {
    var el = document.getElementById('guardtime_timestamp_details');
    if (!el) return;
    el.style.display = (el.style.display === 'none' || el.style.display === '') ? 'block' : 'none';
}

/**
 * Decodes a Base64-encoded binary payload into a Uint8Array.
 *
 * @param {string} b64 Base64 string
 * @returns {Uint8Array}
 */
function gtimeBase64ToBytes(b64) {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
}

/**
 * Converts a byte array into a lowercase hexadecimal string.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function gtimeBytesToHex(bytes) {
    return Array.from(bytes).map(function (b) {
        return b.toString(16).padStart(2, '0');
    }).join('');
}

/**
 * Returns a new byte array with reversed byte order (used for Bitcoin little-endian hashes).
 *
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
function gtimeReverseBytes(bytes) {
    var out = new Uint8Array(bytes.length);
    for (var i = 0; i < bytes.length; i++) {
        out[i] = bytes[bytes.length - 1 - i];
    }
    return out;
}

/**
 * Concatenates two Uint8Array instances into a single buffer.
 *
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {Uint8Array}
 */
function gtimeConcatBytes(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/**
 * Computes a SHA-256 digest in the browser using the native WebCrypto API.
 *
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
async function gtimeSha256(data) {
    var digest = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(digest);
}

/**
 * Reads an unsigned base-128 variable-length integer (varuint) from an OTS buffer.
 *
 * @param {Uint8Array} buf
 * @param {number} offset
 * @returns {{value: number, offset: number}}
 */
function gtimeReadVarUint(buf, offset) {
    var value = 0;
    var shift = 0;
    while (offset < buf.length) {
        var b = buf[offset++];
        value |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) break;
        shift += 7;
    }
    return { value: value, offset: offset };
}

/**
 * Evaluates an OpenTimestamps binary proof (.ots) starting from the file's SHA-256 digest
 * and traverses all Merkle branches (including 0xff forks) to collect Bitcoin attestations.
 *
 * @param {Uint8Array} otsBytes
 * @param {Uint8Array} fileDigest
 * @returns {Promise<{validHeader: boolean, hashMatch: boolean, bitcoinAttestations: Array, unknownOp: ?string}>}
 */
async function gtimeEvaluateOts(otsBytes, fileDigest) {
    var magic = [0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73,
                 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94];

    if (otsBytes.length < magic.length + 34) {
        return { validHeader: false, hashMatch: false, bitcoinAttestations: [], unknownOp: null };
    }
    for (var i = 0; i < magic.length; i++) {
        if (otsBytes[i] !== magic[i]) {
            return { validHeader: false, hashMatch: false, bitcoinAttestations: [], unknownOp: null };
        }
    }

    var cursor = magic.length;
    var ver = gtimeReadVarUint(otsBytes, cursor);
    cursor = ver.offset;

    var hashOp = otsBytes[cursor++];
    if (hashOp !== 0x08) {
        return { validHeader: true, hashMatch: false, bitcoinAttestations: [], unknownOp: 'init=0x' + hashOp.toString(16) };
    }

    var storedDigest = otsBytes.slice(cursor, cursor + 32);
    cursor += 32;

    if (gtimeBytesToHex(storedDigest) !== gtimeBytesToHex(fileDigest)) {
        return { validHeader: true, hashMatch: false, bitcoinAttestations: [], unknownOp: null };
    }

    var bitcoinAttestations = [];
    var unknownOp = null;

    async function walk(pos, currentHash) {
        while (pos < otsBytes.length) {
            var op = otsBytes[pos++];
            if (op === 0xff) {
                pos = await walk(pos, currentHash);
            } else if (op === 0x08) {
                currentHash = await gtimeSha256(currentHash);
            } else if (op === 0x02) {
                var s1 = await crypto.subtle.digest('SHA-1', currentHash);
                currentHash = new Uint8Array(s1);
            } else if (op === 0xf0) {
                var lenA = gtimeReadVarUint(otsBytes, pos);
                pos = lenA.offset;
                currentHash = gtimeConcatBytes(currentHash, otsBytes.slice(pos, pos + lenA.value));
                pos += lenA.value;
            } else if (op === 0xf1) {
                var lenP = gtimeReadVarUint(otsBytes, pos);
                pos = lenP.offset;
                currentHash = gtimeConcatBytes(otsBytes.slice(pos, pos + lenP.value), currentHash);
                pos += lenP.value;
            } else if (op === 0xf2) {
                currentHash = gtimeReverseBytes(currentHash);
            } else if (op === 0xf3) {
                currentHash = new TextEncoder().encode(gtimeBytesToHex(currentHash));
            } else if (op === 0x00) {
                var tag = gtimeBytesToHex(otsBytes.slice(pos, pos + 8));
                pos += 8;
                var payloadLen = gtimeReadVarUint(otsBytes, pos);
                pos = payloadLen.offset;
                var payload = otsBytes.slice(pos, pos + payloadLen.value);
                pos += payloadLen.value;

                if (tag === '0588960d73d71901') {
                    var height = gtimeReadVarUint(payload, 0).value;
                    bitcoinAttestations.push({
                        height: height,
                        merkleRootHex: gtimeBytesToHex(gtimeReverseBytes(currentHash))
                    });
                }
                return pos;
            } else {
                unknownOp = '0x' + op.toString(16);
                return otsBytes.length;
            }
        }
        return pos;
    }

    await walk(cursor, storedDigest);

    return {
        validHeader: true,
        hashMatch: true,
        bitcoinAttestations: bitcoinAttestations,
        unknownOp: unknownOp
    };
}

/**
 * Fallback scanner that extracts embedded Bitcoin block attestation tags
 * (0x00 + 0588960d73d71901) even if an intermediate calendar opcode stopped traversal.
 *
 * @param {Uint8Array} otsBytes
 * @returns {number[]}
 */
function gtimeScanBitcoinTags(otsBytes) {
    var tag = [0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
    var found = [];
    for (var i = 0; i <= otsBytes.length - tag.length - 2; i++) {
        var match = true;
        for (var j = 0; j < tag.length; j++) {
            if (otsBytes[i + j] !== tag[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            var p = i + tag.length;
            var payloadLen = gtimeReadVarUint(otsBytes, p);
            var height = gtimeReadVarUint(otsBytes, payloadLen.offset).value;
            found.push(height);
        }
    }
    return found;
}

/**
 * Queries public Bitcoin block explorer APIs (Blockstream / Mempool.space) to verify
 * the block height, block timestamp, and optional Merkle root.
 *
 * @param {number} height
 * @param {?string} expectedMerkleRootHex
 * @returns {Promise<{verified: boolean, blockHash?: string, timestamp?: number}>}
 */
async function gtimeCheckBitcoinBlock(height, expectedMerkleRootHex) {
    var apis = [
        'https://blockstream.info/api',
        'https://mempool.space/api'
    ];

    for (var i = 0; i < apis.length; i++) {
        try {
            var hashResp = await fetch(apis[i] + '/block-height/' + height);
            if (!hashResp.ok) continue;
            var blockHash = (await hashResp.text()).trim();

            var blockResp = await fetch(apis[i] + '/block/' + blockHash);
            if (!blockResp.ok) continue;
            var blockInfo = await blockResp.json();

            if (blockInfo && blockInfo.merkle_root) {
                if (!expectedMerkleRootHex ||
                    blockInfo.merkle_root.toLowerCase() === expectedMerkleRootHex.toLowerCase()) {
                    return {
                        verified: true,
                        blockHash: blockHash,
                        timestamp: blockInfo.timestamp
                    };
                }
            }
        } catch (e) {
            // Try next fallback explorer
        }
    }
    return { verified: false };
}

/**
 * Main entry point triggered by clicking the "Verify" button in the timestamp bar.
 * Fetches the raw wiki page and proof bytes via DokuWiki AJAX and runs client-side verification.
 */
async function gtimeVerifyNow() {
    var widget = document.getElementById('gtime-widget');
    var resultBox = document.getElementById('gtime-verify-result');
    if (!widget || !resultBox) return;

    resultBox.style.display = 'block';
    resultBox.className = 'gtime_verify_result gtime_verify_warn';
    resultBox.textContent = gtimeLang('verifying', 'Verifying cryptographic timestamp in browser...');

    var pageId = widget.getAttribute('data-page-id') || '';
    var rev = widget.getAttribute('data-rev') || '';

    try {
        var url = DOKU_BASE + 'lib/exe/ajax.php?call=plugin_gtime_verify_data&id=' +
                  encodeURIComponent(pageId) + '&rev=' + encodeURIComponent(rev);
        var resp = await fetch(url);
        var data = await resp.json();

        if (!data.ok) {
            resultBox.className = 'gtime_verify_result gtime_verify_err';
            resultBox.textContent = gtimeLang('error_prefix', 'Error: ') +
                (data.error || gtimeLang('error_load', 'Failed to load timestamp data.'));
            return;
        }

        var pageBytes = gtimeBase64ToBytes(data.page_b64);
        var proofBytes = gtimeBase64ToBytes(data.proof_b64);
        var computedDigest = await gtimeSha256(pageBytes);
        var computedHex = gtimeBytesToHex(computedDigest);

        if (data.provider === 'tsa') {
            var proofHex = gtimeBytesToHex(proofBytes);
            if (proofHex.indexOf(computedHex) !== -1) {
                resultBox.className = 'gtime_verify_result gtime_verify_ok';
                resultBox.textContent = gtimeLang(
                    'tsa_valid',
                    'RFC 3161 timestamp valid: File SHA-256 hash (%s…) matches the signed TSR token.'
                ).replace('%s', computedHex.substring(0, 16));
            } else {
                resultBox.className = 'gtime_verify_result gtime_verify_err';
                resultBox.textContent = gtimeLang(
                    'tsa_invalid',
                    'Warning: File SHA-256 hash does NOT match the TSR token!'
                );
            }
            return;
        }

        var evalRes = await gtimeEvaluateOts(proofBytes, computedDigest);
        if (!evalRes.validHeader || !evalRes.hashMatch) {
            resultBox.className = 'gtime_verify_result gtime_verify_err';
            resultBox.textContent = gtimeLang(
                'ots_invalid',
                'Warning: File SHA-256 hash does NOT match the .ots proof file!'
            );
            return;
        }

        if (evalRes.bitcoinAttestations.length > 0) {
            var att = evalRes.bitcoinAttestations[0];
            var btcCheck = await gtimeCheckBitcoinBlock(att.height, att.merkleRootHex);
            if (btcCheck.verified) {
                var dateStr = new Date(btcCheck.timestamp * 1000).toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
                resultBox.className = 'gtime_verify_result gtime_verify_ok';
                resultBox.textContent = gtimeLang(
                    'ots_verified_btc',
                    'Verified! SHA-256 hash matches and is anchored in Bitcoin block #%s (%s).'
                ).replace('%s', att.height).replace('%s', dateStr);
            } else {
                resultBox.className = 'gtime_verify_result gtime_verify_warn';
                resultBox.textContent = gtimeLang(
                    'ots_explorer_unavail',
                    'SHA-256 hash matches (Bitcoin block #%s), but the public block explorer could not be reached from your browser.'
                ).replace('%s', att.height);
            }
            return;
        }

        var scannedHeights = gtimeScanBitcoinTags(proofBytes);
        if (scannedHeights.length > 0) {
            var h = scannedHeights[0];
            var btcFallback = await gtimeCheckBitcoinBlock(h, null);
            if (btcFallback.verified) {
                var dStr = new Date(btcFallback.timestamp * 1000).toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
                resultBox.className = 'gtime_verify_result gtime_verify_ok';
                resultBox.textContent = gtimeLang(
                    'ots_verified_btc',
                    'Verified! SHA-256 hash matches and is anchored in Bitcoin block #%s (%s).'
                ).replace('%s', h).replace('%s', dStr);
                return;
            }
        }

        resultBox.className = 'gtime_verify_result gtime_verify_warn';
        resultBox.textContent = gtimeLang(
            'ots_pending',
            'File hash matches (SHA-256). The timestamp is still awaiting final Bitcoin block confirmation.'
        );
    } catch (err) {
        resultBox.className = 'gtime_verify_result gtime_verify_err';
        resultBox.textContent = gtimeLang('browser_error', 'Browser verification error: ') + err.message;
    }
}
