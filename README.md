# CyberSecElite detections

Detection engineering published by **[CyberSecElite, LLC](https://cybersecelite.com)**,
written by **Diyorbek Juraev**. This repository holds Defender XDR KQL, Sentinel KQL and Splunk searches, hunts, offline
tests and the research behind them, focused on vulnerabilities that are being exploited
in the wild. Each pack is also published, with its trust state and validation ledger, in
the [CyberSecElite Intelligence hub](https://cybersecelite.com/intelligence/).

| Pack | Covers | Version | Status | On cybersecelite.com |
|---|---|---|---|---|
| [php2shell](php2shell/) | PHP runtime RCE: CVE-2026-109618 and CVE-2026-109619 (CISA KEV, added 2026-10-26) | 1.0 (2026-11-06) | Experimental | [Advisory](https://cybersecelite.com/intelligence/use-cases/php2shell-php-runtime-rce/) |

| [DNS tunneling and TXT-heavy queries](dns-tunneling-txt-heavy-queries/) | DNS volume and long-label fan-out in Splunk and Sentinel | 2026-12-03 | AI Generated | [Use case](https://cybersecelite.com/intelligence/use-cases/dns-tunneling-txt-heavy-queries/) |
| [GeoServer](geoserver-november-2026-kev/) | CVE-2026-120705 and CVE-2026-129243 exposure inventory and Java child-shell triage | 2026-12-03 | AI Generated | [Hub advisory](https://cybersecelite.com/intelligence/use-cases/geoserver-november-2026-kev/) |
| [TYPO3 core](typo3-core-upload-disclosure/) | CVE-2026-125160 deployed package inventory | 2026-12-03 | AI Generated | [Hub advisory](https://cybersecelite.com/intelligence/use-cases/typo3-core-upload-disclosure/) |

## Keeping the catalogs in sync

Author changes in the frontend intelligence catalog and rebuild the hub. Copy the generated downloads into their repository pack, keeping the same filenames and any upstream license notices. Before publishing, run `python3 scripts/check-hub.py --frontend /path/to/cybersecelite-frontend`. After deployment, run `python3 scripts/check-hub.py` to compare every rule against the public downloads. The daily GitHub Actions check reports missing, extra or changed files.

## Conventions

- **Status.** *Experimental* means the logic passes offline tests and every claim has
  been checked against primary sources, but the searches have not yet been run in a
  Splunk instance. *Production* means they have been run there and tuned.
- **Every claim is sourced.** Each pack links the vendor advisory, the CVE and KEV
  record, and any vendor or source-code evidence for the log strings it relies on.
- **Tests read the shipped files.** Each pack's offline test pulls its regexes straight
  from the `.spl` files and the README's copy-paste Splunk tests, so they cannot drift
  apart unnoticed.
- **How packs are prepared.** Drafts are written with AI assistance, then verified by
  the author against the cited sources before release. Each pack's README says what was
  and was not validated. On cybersecelite.com, these packs carry the "AI Generated"
  trust label until recorded validation or a named analyst review supports a higher one.

## Reporting issues

Open an issue with the pack name, your Splunk version, and (redacted) sample events.
Field results from real environments are especially welcome.

## License

CyberSecElite licenses its original material under [Apache License 2.0](LICENSE). Two DNS rules derived from Threat Atlas retain the [upstream MIT license and copyright notice](dns-tunneling-txt-heavy-queries/LICENSE-Threat-Atlas). The [rule license inventory](rule-licenses.csv) identifies the applicable license, notice and source for each downloadable rule. Include the applicable notices when redistributing the files. See [NOTICE](NOTICE).
