# TYPO3 core package exposure

CISA added CVE-2026-125160 to KEV on November 30, 2026. TYPO3 documents an upload-path disclosure and publishes a separate fixed version for each release branch. [Vendor advisory](https://news.typo3.com/security/advisory/typo3-core-sa-2026-029) · [CISA catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

The [Splunk inventory search](cse-det-typo3-core-affected-version-splunk-v1.spl) reads a lookup named `typo3_deployed_packages.csv`. Populate it from the active deployment’s Composer lockfile or SBOM. Include the fields `asset`, `deployment`, `package` and `version`. Retire superseded snapshots before running the search.

For example, a row for `typo3/cms-core` version `13.4.39` should match, while `13.4.40` should drop out after the update. Validate the running version and upload configuration before prioritizing the result. Forks, prereleases, vendor backports and installations outside the inventory require separate review. The search has not been executed in a live Splunk instance.
