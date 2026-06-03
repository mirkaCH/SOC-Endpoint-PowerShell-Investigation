# SOC Escalation Summary

## Escalation Reason

Suspicious PowerShell activity on Windows endpoint with possible phishing-led malware execution.

## Case Summary

- Affected host: `WIN-MKT-024`
- Affected user: `marketing_user`
- Alert type: Suspicious PowerShell execution
- Severity: High
- Primary concern: Outlook launched PowerShell with encoded command and external download activity

## Key Evidence

```text
OUTLOOK.EXE → powershell.exe → certutil.exe → update.exe → reg.exe
```

## Observed Indicators

- PowerShell launched by Outlook
- Encoded PowerShell command
- ExecutionPolicy Bypass
- Certutil external download
- Executable launched from Temp directory
- Registry Run key modification
- Suspicious outbound network connections

## Requested SOC Review

Please validate:

1. Whether this activity represents malware execution.
2. Whether the external IP addresses are known malicious or suspicious.
3. Whether persistence was successfully established.
4. Whether lateral movement or credential access indicators exist.
5. Whether additional endpoints show similar activity.

## Recommended Immediate Actions

- Preserve logs.
- Consider isolating endpoint.
- Review email source and attachment.
- Search across environment for same command line, hash, file path, and destination IP.
