# MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|---|---|---:|---|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 | User opened suspicious email attachment before alert |
| Execution | PowerShell | T1059.001 | PowerShell launched with encoded command |
| Defense Evasion | Deobfuscate/Decode Files or Information | T1140 | Encoded command requires decoding/review |
| Defense Evasion | Impair Defenses / Bypass Execution Policy | T1562 | ExecutionPolicy Bypass observed |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | External HTTP/HTTPS connections |
| Persistence | Registry Run Keys / Startup Folder | T1060 / T1547.001 | Registry Run key modification observed |

## Summary

The simulated activity maps to common attacker behaviours associated with phishing-led execution, suspicious PowerShell use, external download activity, and persistence.
