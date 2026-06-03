# Ticket Notes: Suspicious PowerShell Endpoint Alert

## Initial Partner Report

Partner reported a suspicious PowerShell alert on endpoint `WIN-MKT-024`. The affected user is `marketing_user`. Alert occurred shortly after the user opened an email attachment in Outlook.

## Initial Review

Reviewed simulated logs:

- Windows Event ID 4688 process creation logs
- PowerShell activity logs
- Endpoint network connection logs

Observed suspicious process chain:

```text
OUTLOOK.EXE → powershell.exe → certutil.exe → update.exe → reg.exe
```

## Evidence Reviewed

- PowerShell launched by Outlook.
- PowerShell used encoded command and bypass indicators.
- Certutil attempted external download from `198.51.100.77`.
- Suspicious executable ran from `C:\Users\marketing_user\AppData\Local\Temp\update.exe`.
- Registry Run key added for persistence.

## Partner Context Requested

Asked partner to confirm:

1. Was any authorised IT maintenance running on the endpoint?
2. Did the user open an email attachment before the alert?
3. Is `update.exe` a known or authorised business application?
4. Are there similar alerts on other endpoints?
5. Has the endpoint been isolated or kept online?

## Recommendation

Recommend containment and SOC escalation due to suspicious process chain and possible phishing-led malware execution.
