# Azure Microsoft Sentinel Honeypot Lab

## Project Overview

This project involved deploying a Windows virtual machine
in Microsoft Azure as a honeypot, collecting Windows
security events, investigating failed authentication
attempts using Microsoft Sentinel, and visualizing their
geographic distribution.

## Technologies Used

- Microsoft Azure
- Microsoft Sentinel (SIEM)
- Azure Log Analytics
- Windows Event Viewer
- Kusto Query Language (KQL)
- Microsoft Sentinel Watchlists
- IP Geolocation

## Project Objectives

- Gain hands-on experience with cloud security monitoring.
- Investigate Windows authentication events.
- Develop KQL skills for security log analysis.
- Enrich source IP addresses with geographic information.
- Visualize failed authentication activity.

## Architecture

Internet traffic → Azure Windows VM → Windows Security Logs
→ Log Analytics Workspace → Microsoft Sentinel
→ GeoIP Enrichment → Attack Map

## KQL Investigation

Windows Security Event ID 4625 was used to investigate 
failed authentication attempts. Source IP addresses were
enriched using a GeoIP watchlist.

```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent
    | where IpAddress == "45.184.48.247"
    | where EventID == 4625
    | order by TimeGenerated desc
    | evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network);
WindowsEvents
| project TimeGenerated, Computer, IpAddress, cityname,
          countryname, latitude, longitude
```

## Attack Map and Results

[attack-map.webp.png ](https://github.com/Equiah777/azure-sentinel-honeypot-lab/blob/main/attack-map.webp.png)

The attack map displayed failed authentication activity
from geographically distributed source IP addresses.

Düsseldorf, Germany, had the highest displayed count among
individually named locations, at approximately 11,600 events.

IP geolocation does not establish an attacker's actual
physical location, and failed authentication events do
not establish successful compromise or unique attackers.

## Skills Developed

- Cloud security monitoring
- SIEM configuration
- Security log analysis
- KQL querying
- IP geolocation enrichment
- Security data visualization

## Future Improvements

- Automate infrastructure deployment using Terraform.
- Develop custom detection rules.
- Conduct incident triage and investigation.
- Implement automated incident response workflows.
- Improve network isolation and security controls.

## Acknowledgments

This hands-on project was completed following Josh
Madakor's Microsoft Sentinel honeypot tutorial.

The original lab environment is no longer available,
but its attack map and investigation query have been
retained.
