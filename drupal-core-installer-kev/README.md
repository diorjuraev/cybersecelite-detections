# Drupal core installer exposure and access review

CISA added CVE-2026-132165 to KEV on November 24, 2026 and CVE-2026-136716 on November 27. Drupal issued a second installer advisory after finding that some sites in unusual or incomplete installation states remained exposed after the first update. [First Drupal advisory](https://www.drupal.org/sa-core-2026-017) · [Follow-up advisory](https://www.drupal.org/sa-core-2026-019) · [Hub advisory](https://cybersecelite.com/intelligence/use-cases/drupal-core-installer-kev/)

| Rule | Required input | How to interpret a match |
| --- | --- | --- |
| [Installed packages · Splunk](cse-det-drupal-installer-packages-splunk-v1.spl) | A current lookup named `drupal_deployed_packages.csv` with `asset`, `deployment`, `package` and `version` columns. Supply stable numeric versions of the deployed `drupal/core` package. | Returns one row for each matching deployment and CVE. Verify the running release, vendor backports and installer configuration. |
| [Installer access · Splunk](cse-hunt-drupal-installer-access-splunk-v1.spl) | CIM Web logs with source, destination, URL and status. Map the logged destination to a deployment using `drupal_sites.csv` with `dest` and `deployment` columns. | Groups installer requests on known Drupal sites. Correlate the source, response status and timing with maintenance windows, deployment records and administrative changes. |
| [Assessed vulnerabilities · Defender XDR](cse-hunt-drupal-installer-kev-xdr-v1.kql) | Defender Vulnerability Management device software inventory. | Returns assessments for either CVE. Incomplete package coverage and stale assessments can affect the result. |

### Fixed versions by advisory

| Branch | CVE-2026-132165 | CVE-2026-136716 |
| --- | --- | --- |
| 10.6 | 10.6.22 | 10.6.23 |
| 11.3 | 11.3.22 | 11.3.23 |
| 11.4 | 11.4.13 | 11.4.14 |

The package search uses the vendor ranges for older releases. Evaluate prereleases, development versions and custom builds separately. A fixed version does not establish when remediation happened. Access attempts can originate from routine scans or legitimate maintenance. Live SIEM execution and environment-specific tuning remain unverified.
