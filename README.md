# CyberSecElite detections

CyberSecElite, LLC publishes detection and hunting queries for Splunk, Microsoft Sentinel and Microsoft Defender XDR. Maintained by Diyorbek Juraev, this repository is the GitHub source for the rule downloads in the [CyberSecElite Intelligence Hub](https://cybersecelite.com/intelligence/detections/).

## Choose a pack

| Pack | Platform | Rules | When to use it |
| --- | --- | ---: | --- |
| [PHP2Shell](php2shell/) | Splunk | 3 | Investigate PHP request-startup memory errors and shells launched by web workers in the context of CVE-2026-109618 and CVE-2026-109619. [Hub advisory](https://cybersecelite.com/intelligence/use-cases/php2shell-php-runtime-rce/) |
| [DNS tunneling and TXT-heavy queries](dns-tunneling-txt-heavy-queries/) | Sentinel and Splunk | 4 | Hunt for unusually long DNS names, high TXT volume, or bursts of distinct long labels from one client. [Hub use case](https://cybersecelite.com/intelligence/use-cases/dns-tunneling-txt-heavy-queries/) |
| [GeoServer](geoserver-november-2026-kev/) | Defender XDR | 2 | Find devices assessed for CVE-2026-120705 or CVE-2026-129243, or investigate shells launched by a Java process associated with GeoServer. [Hub advisory](https://cybersecelite.com/intelligence/use-cases/geoserver-november-2026-kev/) |
| [TYPO3 core](typo3-core-upload-disclosure/) | Splunk | 1 | Compare deployed Composer package versions with the affected ranges for CVE-2026-125160. Requires a current deployment inventory lookup. [Hub advisory](https://cybersecelite.com/intelligence/use-cases/typo3-core-upload-disclosure/) |
| [Drupal core installer](drupal-core-installer-kev/) | Splunk and Defender XDR | 3 | Check deployed versions for CVE-2026-132165 and CVE-2026-136716, or review historical installer access on known Drupal sites. [Hub advisory](https://cybersecelite.com/intelligence/use-cases/drupal-core-installer-kev/) |

Start with the pack README for the required telemetry, setup and false positives. Download a tagged revision for repeatable investigations. [GitHub Releases](https://github.com/diorjuraev/cybersecelite-detections/releases)

## Validation and tuning

The hub labels all thirteen rules **AI Generated**. The PHP2Shell pack also uses **Experimental** for its Splunk searches. Its offline tests read the shipped expressions and check their behavior against sample events. The TYPO3 tests exercise affected and fixed versions across five release branches. Live SIEM execution and environment-specific tuning remain unverified. [Hub validation ledger](https://cybersecelite.com/intelligence/validation/)

## Contributing rules

1. Update the frontend intelligence catalog and rebuild the hub downloads.
2. Copy each generated rule into its pack with the same filename. Update the pack README and the [rule license inventory](rule-licenses.csv). Include the applicable upstream notice for imported content.
3. Check the licenses and compare all files with the generated frontend checkout before opening the release PRs.

```sh
python3 scripts/check-licenses.py
python3 scripts/check-hub.py --frontend /path/to/cybersecelite-frontend
```

After deployment, run `python3 scripts/check-hub.py` to compare the repository with the public hub. The scheduled check reports missing, extra or changed files. [Parity workflow](https://github.com/diorjuraev/cybersecelite-detections/actions/workflows/hub-parity.yml)

## Reporting issues

For tuning feedback, open an issue with the rule ID, platform version and a redacted or synthetic event. Report suspected credentials, unsafe behavior or publication weaknesses privately through the [security policy](SECURITY.md).

## Licensing

CyberSecElite licenses its original material under [Apache License 2.0](LICENSE). Two DNS queries derived from Threat Atlas retain their [MIT license and copyright notice](dns-tunneling-txt-heavy-queries/LICENSE-Threat-Atlas). The [rule license inventory](rule-licenses.csv) identifies the license, source and notice for each download. Preserve the applicable notices when redistributing files. [NOTICE](NOTICE)
