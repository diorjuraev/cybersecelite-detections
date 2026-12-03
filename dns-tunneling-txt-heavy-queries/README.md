# DNS tunneling and TXT-heavy queries

Four AI-generated hunting queries accompany the [hub use case](https://cybersecelite.com/intelligence/use-cases/dns-tunneling-txt-heavy-queries/).

| Query | What it selects |
|---|---|
| [Splunk long-name hunt](cse-det-dns-tunnel-splunk-v1.spl) | Repeated long names with many distinct subdomains |
| [Sentinel TXT volume](cse-det-dns-tunnel-sentinel-v1.kql) | High TXT volume from one client in five minutes |
| [Splunk TXT label fan-out](cse-hunt-dns-txt-fanout-splunk-v1.spl) | A burst of distinct long TXT labels under one immediate parent |
| [Sentinel TXT label fan-out](cse-hunt-dns-txt-fanout-sentinel-v1.kql) | The same fan-out pattern using ASIM DNS events |

The first two queries come from [Threat Atlas](https://github.com/Virtualhaggis/usecaseintel/blob/5740cbb152d11388a3815aaf9ede6af70638b5c8/use_cases/c2/UC_DNS_TUNNEL.yml). Their [MIT license](LICENSE-Threat-Atlas) accompanies this pack.

The new hunts require query names, client addresses, query types and timestamps from Splunk CIM Network Resolution or Microsoft Sentinel ASIM DNS. In one ten-minute window, a client must make at least 40 TXT requests with at least 20 distinct leftmost labels of 32 or more characters under the same parent. Use a single resolver vantage point. Certificate validation and security tools can produce similar traffic. Review client and endpoint context before escalating.

These queries have not been executed in a live SIEM. The hub lists telemetry, tuning guidance and validation status for each artifact.
