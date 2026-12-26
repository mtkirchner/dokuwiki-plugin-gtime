<?php
/**
 * German language strings for the gtime plugin.
 *
 * @license Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @author  Michael Kirchner <michael@hirnreck.de>
 */

$lang['encoding']   = 'utf-8';
$lang['direction']  = 'ltr';

$lang['Validation_failed'] = 'Validierung fehlgeschlagen';
$lang['Status_pending']    = 'Warte auf Blockchain-Bestätigung';
$lang['Legacy_timestamp']  = 'Alter GuardTime-Zeitstempel (.gtts) vorhanden – Seite neu speichern für neuen Zeitstempel.';
$lang['pagesign']          = 'Zeitstempel erstellt am';
$lang['Verify_Button']     = 'Prüfen';
$lang['Details_Button']    = 'Information';
$lang['Download_Button']   = 'Herunterladen';
$lang['Registration_Time'] = 'Zeitpunkt der Erstellung';
$lang['Issuer_Name']       = 'Zeitstempeldienst';
$lang['Proof_Status']      = 'Nachweis-Status';
$lang['Hash_Algorithm']    = 'Hash-Algorithmus';
$lang['Message_Hash']      = 'SHA-256 Hash der Datei';
$lang['Timestamp_missing'] = 'Die Zeitstempel-Datei ist nicht vorhanden.';

// JavaScript client-side verification strings (exposed via JSINFO['plugins']['gtime'])
$lang['js']['verifying']          = 'Prüfe kryptografischen Zeitstempel im Browser...';
$lang['js']['error_prefix']       = 'Fehler: ';
$lang['js']['error_load']         = 'Daten konnten nicht geladen werden.';
$lang['js']['tsa_valid']          = 'RFC 3161 Zeitstempel gültig: Der SHA-256-Hash der Datei (%s…) ist im signierten TSR-Token enthalten.';
$lang['js']['tsa_invalid']        = 'Warnung: Der SHA-256-Hash der Datei stimmt NICHT mit dem TSR-Token überein!';
$lang['js']['ots_invalid']        = 'Warnung: Der SHA-256-Hash der Datei stimmt NICHT mit der .ots-Datei überein!';
$lang['js']['ots_verified_btc']   = 'Verifiziert! SHA-256-Hash stimmt überein und ist in Bitcoin-Block #%s (%s) verankert.';
$lang['js']['ots_explorer_unavail'] = 'SHA-256-Hash stimmt überein (Bitcoin-Block #%s), aber der Block-Explorer konnte im Browser gerade nicht erreicht werden.';
$lang['js']['ots_pending']        = 'Datei-Hash stimmt exakt überein (SHA-256). Der Zeitstempel wartet noch auf die finale Bitcoin-Block-Bestätigung.';
$lang['js']['browser_error']      = 'Fehler bei der Browser-Prüfung: ';

$lang['README_OTS'] = <<<EOT
================================================================================
gtime Plugin für DokuWiki – OpenTimestamps (OTS) Zeitstempel-Nachweis
https://www.dokuwiki.org/plugin:gtime
================================================================================

INHALT DIESES ARCHIVS
1. Die unveränderte Rohdatendatei der DokuWiki-Seite (bei älteren Revisionen
   aus dem Attic im Original-.gz-Format – bitte für die Prüfung NICHT entpacken!).
2. Die zugehörige kryptografische OpenTimestamps-Beweisdatei (.ots).
3. Diese Anleitung (README.txt).

--------------------------------------------------------------------------------
METHODE 1: Prüfung im Webbrowser (ohne Installation / Hausmittel)
--------------------------------------------------------------------------------
1. Öffne https://opentimestamps.org in einem beliebigen Webbrowser.
2. Ziehe zuerst die .ots-Datei in das Verifizierungsfeld und wähle danach
   die zugehörige Wiki-Seitendatei aus diesem ZIP-Archiv aus.
3. Der Browser berechnet den SHA-256-Hash lokal und zeigt die Bitcoin-Blocknummer
   sowie den bestätigten UTC-Zeitstempel an.

--------------------------------------------------------------------------------
METHODE 2: Manuelle Schritt-für-Schritt-Prüfung mit Bordmitteln (ohne OTS-Tools)
--------------------------------------------------------------------------------
Du kannst die Integrität auch rein mit Standard-Werkzeugen (sha256sum / PowerShell
und einem Webbrowser) nachvollziehen:

Schritt 1 – SHA-256-Hash der Wiki-Seitendatei berechnen:
  * Linux / macOS:
      sha256sum <DATEINAME>
  * Windows (PowerShell):
      Get-FileHash <DATEINAME> -Algorithm SHA256

Schritt 2 – Gespeicherten Hash in der .ots-Datei prüfen:
  Die Bytes 34 bis 65 (0-basiert: 33..64) der .ots-Datei enthalten den exakten
  32-Byte-SHA-256-Hash der Datei zum Zeitpunkt der Stempelung:
  * Linux / macOS:
      xxd -p -s 33 -l 32 <DATEINAME>.ots
  * Windows (PowerShell):
      ([System.BitConverter]::ToString((Get-Content <DATEINAME>.ots -Encoding Byte -TotalCount 65)[33..64]) -replace '-','').ToLower()

Schritt 3 – Merkle-Pfad & Bitcoin-Block gegenprüfen:
  Mit dem offiziellen OpenTimestamps-Client (https://opentimestamps.org) kannst
  du ohne eigenen Bitcoin-Node den Merkle-Root bis zur Bitcoin-Blockchain
  durchrechnen lassen:
      pip install opentimestamps-client
      ots --no-bitcoin verify <DATEINAME>.ots -f <DATEINAME>

  Das Tool gibt eine Blocknummer (z. B. 981603) und einen 64-stelligen
  "merkleroot" aus. Diesen kannst du direkt über jeden öffentlichen Bitcoin-
  Block-Explorer prüfen (z. B. https://mempool.space/de):
  1. Öffne https://mempool.space/de/block/<BLOCKNUMMER> und klicke auf "Details"
     (oder rufe https://mempool.space/api/block-height/<BLOCKNUMMER> auf, kopiere
     den Block-Hash und öffne https://mempool.space/api/block/<BLOCK-HASH>).
  2. Vergleiche den dort angezeigten Wert "merkle_root" mit der Ausgabe von ots.
     Stimmen beide überein, ist der Zeitstempel mathematisch bewiesen.

Direkter Prüf-Befehl für diese Datei:
EOT;

$lang['README_TSA'] = <<<EOT
================================================================================
gtime Plugin für DokuWiki – RFC 3161 TSA Zeitstempel-Nachweis
https://www.dokuwiki.org/plugin:gtime
================================================================================

INHALT DIESES ARCHIVS
1. Die unveränderte Rohdatendatei der DokuWiki-Seite (bei älteren Revisionen
   aus dem Attic im Original-.gz-Format – bitte für die Prüfung NICHT entpacken!).
2. Die signierte RFC-3161-Zeitstempelantwort (.tsr).
3. Diese Anleitung (README.txt).

--------------------------------------------------------------------------------
VORBEREITUNG: Zertifikate des Zeitstempeldienstes laden
--------------------------------------------------------------------------------
Für die unabhängige Prüfung benötigst du die öffentlichen Zertifikate des
verwendeten TSA-Servers (bei freeTSA.org unter https://freetsa.org):
  * Root-CA-Zertifikat:    https://freetsa.org/files/cacert.pem
  * Signatur-Zertifikat:   https://freetsa.org/files/tsa.crt

--------------------------------------------------------------------------------
METHODE 1: Prüfung mit OpenSSL (Standard-Bordmittel unter Linux / macOS / Git Bash)
--------------------------------------------------------------------------------
1. Zeitstempel-Details (Zeitpunkt, Hash, Policy) im Klartext anzeigen:
     openssl ts -reply -in <DATEINAME>.tsr -text

2. Kryptografische Signatur und Zertifikatskette gegen die Datei prüfen:
     openssl ts -verify -data <DATEINAME> -in <DATEINAME>.tsr -CAfile cacert.pem -untrusted tsa.crt

   Bei erfolgreicher Prüfung erscheint: "Verification: OK".

--------------------------------------------------------------------------------
METHODE 2: Prüfung mit Python (plattformübergreifend unter Windows / Linux / macOS)
--------------------------------------------------------------------------------
Falls OpenSSL nicht installiert ist, genügt eine Standard-Python-Installation:
     pip install rfc3161-client

Direkter Einzeiler zur vollständigen Prüfung von Hash, Signatur und Zertifikatskette
(passe ggf. den Dateinamen an):

Direkter Prüf-Befehl für diese Datei:
EOT;
