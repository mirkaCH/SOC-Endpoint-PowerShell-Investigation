# Incident Report: Suspicious PowerShell Execution on Windows Endpoint

**Author:** Miroslawa Chatys  
**Case type:** Endpoint Security / Suspicious PowerShell  
**Severity:** High  
**Status:** Escalated to SOC  
**Data type:** Simulated portfolio data

## Executive Summary

A simulated partner ticket reported suspicious PowerShell execution on a Windows workstation used by `marketing_user`. The activity occurred shortly after the user opened an email attachment in Outlook. PowerShell was launched by Outlook and included suspicious command-line indicators such as `-ExecutionPolicy Bypass` and `-EncodedCommand`.

Additional activity showed use of `certutil.exe` to download a file from an external IP address, execution of `update.exe` from the user Temp directory, and a registry Run key modification for persistence.

This behaviour is suspicious and may indicate phishing-led malware execution. The case was escalated to SOC for deeper investigation and validation.

## Key Findings

- PowerShell was launched by Outlook.
- PowerShell used suspicious execution flags.
- Certutil attempted to download a file from an external destination.
- A suspicious executable ran from the user Temp directory.
- A Run key registry modification was observed.
- Outbound network connections were observed from the suspicious executable.

## Timeline

| Time UTC | Event |
|---|---|
| 08:41:13 | Outlook launched PowerShell with encoded command |
| 08:41:29 | Certutil attempted external download |
| 08:42:03 | Suspicious executable launched from Temp |
| 08:43:15 | Command shell executed discovery commands |
| 08:44:19 | Registry Run key created for persistence |
| 08:47:51 | Repeated outbound connection observed |

## Recommended Actions

1. Isolate the affected endpoint if active compromise is suspected.
2. Preserve logs and avoid deleting evidence before SOC review.
3. Reset the affected user's password if credential exposure is suspected.
4. Review email delivery and attachment activity.
5. Review endpoint detections and network connections.
6. Search for similar activity across other endpoints.
7. Escalate to SOC for deeper investigation and remediation guidance.

## Conclusion

The activity is suspicious due to the process chain and command-line indicators. The most important evidence is the sequence: Outlook → PowerShell → certutil download → executable from Temp → persistence attempt. This should be treated as a high-risk endpoint alert requiring SOC review.
