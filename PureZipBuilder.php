<?php
/**
 * Pure PHP ZIP archive generator (fallback when ext-zip / ZipArchive is unavailable).
 *
 * Implemented cleanly from scratch according to the public PKWARE APPNOTE.TXT
 * ZIP file format specification using PHP's built-in crc32() and gzdeflate().
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

namespace dokuwiki\plugin\gtime;

class PureZipBuilder
{
    /** @var array<int, array{name: string, data: string, crc: int, size: int, csize: int, method: int, dosTime: int, offset: int}> */
    private array $entries = [];

    /**
     * Adds a file from disk into the in-memory ZIP structure.
     */
    public function addFile(string $filePath, string $archiveName): bool
    {
        if (!is_readable($filePath)) {
            return false;
        }
        $data = file_get_contents($filePath);
        if ($data === false) {
            return false;
        }
        $mtime = (int)(filemtime($filePath) ?: time());
        $this->addFromString($archiveName, $data, $mtime);
        return true;
    }

    /**
     * Adds an arbitrary binary or text string as a named file entry to the ZIP archive.
     */
    public function addFromString(string $archiveName, string $data, ?int $timestamp = null): void
    {
        $archiveName = str_replace('\\', '/', ltrim($archiveName, '/'));
        $size = strlen($data);
        $crc  = crc32($data);
        $dosTime = $this->unixToDosTime($timestamp ?? time());

        if (function_exists('gzdeflate') && $size > 0) {
            $compressed = gzdeflate($data, 6);
            if ($compressed !== false && strlen($compressed) < $size) {
                $this->entries[] = [
                    'name'    => $archiveName,
                    'data'    => $compressed,
                    'crc'     => $crc,
                    'size'    => $size,
                    'csize'   => strlen($compressed),
                    'method'  => 8, // Deflate
                    'dosTime' => $dosTime,
                    'offset'  => 0,
                ];
                return;
            }
        }

        $this->entries[] = [
            'name'    => $archiveName,
            'data'    => $data,
            'crc'     => $crc,
            'size'    => $size,
            'csize'   => $size,
            'method'  => 0, // Store (uncompressed)
            'dosTime' => $dosTime,
            'offset'  => 0,
        ];
    }

    /**
     * Serializes all local file headers, compressed payloads, central directory,
     * and end-of-central-directory record into a complete binary ZIP stream.
     */
    public function build(): string
    {
        $body = '';
        $centralDir = '';

        foreach ($this->entries as $entry) {
            $offset = strlen($body);
            $nameLen = strlen($entry['name']);

            // Local file header (signature 0x04034b50)
            $localHeader = pack(
                'VvvvvvVVVvv',
                0x04034b50,
                20,               // Version needed to extract (2.0)
                0x0800,           // General purpose bit flag (UTF-8 filenames)
                $entry['method'],
                $entry['dosTime'] & 0xffff,
                ($entry['dosTime'] >> 16) & 0xffff,
                $entry['crc'],
                $entry['csize'],
                $entry['size'],
                $nameLen,
                0                 // Extra field length
            );

            $body .= $localHeader . $entry['name'] . $entry['data'];

            // Central directory file header (signature 0x02014b50)
            $centralDir .= pack(
                'VvvvvvvVVVvvvvvVV',
                0x02014b50,
                20,               // Version made by
                20,               // Version needed to extract
                0x0800,           // UTF-8 flag
                $entry['method'],
                $entry['dosTime'] & 0xffff,
                ($entry['dosTime'] >> 16) & 0xffff,
                $entry['crc'],
                $entry['csize'],
                $entry['size'],
                $nameLen,
                0,                // Extra field length
                0,                // File comment length
                0,                // Disk number start
                0,                // Internal file attributes
                0,                // External file attributes
                $offset           // Relative offset of local header
            ) . $entry['name'];
        }

        $cdOffset = strlen($body);
        $cdSize   = strlen($centralDir);
        $count    = count($this->entries);

        // End of central directory record (signature 0x06054b50)
        $eocd = pack(
            'VvvvvVVv',
            0x06054b50,
            0,
            0,
            $count,
            $count,
            $cdSize,
            $cdOffset,
            0
        );

        return $body . $centralDir . $eocd;
    }

    /**
     * Converts a Unix epoch timestamp into standard MS-DOS 32-bit date/time format.
     */
    private function unixToDosTime(int $unixTime): int
    {
        $dt = getdate($unixTime);
        $year = max(1980, $dt['year']) - 1980;
        return ($year << 25)
            | ($dt['mon'] << 21)
            | ($dt['mday'] << 16)
            | ($dt['hours'] << 11)
            | ($dt['minutes'] << 5)
            | ($dt['seconds'] >> 1);
    }
}
