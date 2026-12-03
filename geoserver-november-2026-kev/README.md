# GeoServer vulnerability and process hunts

CISA added CVE-2026-120705 (XML injection) and CVE-2026-129243 (incorrect authorization) to KEV on November 27, 2026. GeoServer lists both fixes in releases 2.27.7, 2.28.6 and 3.0.2. [Vendor bulletin](https://geoserver.org/vulnerability/2026/11/23/cve-update.html) · [CISA catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

| Defender XDR query | Interpretation |
|---|---|
| [Exposure inventory](cse-hunt-geoserver-kev-inventory-xdr-v1.kql) | Returns device, software version and CVE from Defender Vulnerability Management. Confirm the deployed build. Application packages and containers can be missing from device inventory. |
| [Java child shell](cse-hunt-geoserver-java-child-shell-xdr-v1.kql) | Returns process creations over 24 hours where Java launches a shell and its command line identifies GeoServer. Maintenance jobs and extensions can match. Review the child command, service account and application logs. |

The process hunt is behavioral and cannot attribute activity to a CVE. Deployments with generic servlet-container command lines need an independently verified asset scope. Neither query has been executed in a live Defender tenant. [DeviceTvmSoftwareVulnerabilities](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table) · [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
