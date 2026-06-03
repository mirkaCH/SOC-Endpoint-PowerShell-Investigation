# SOC Escalation Template

## Subject

Suspicious PowerShell Execution on Windows Endpoint

## Summary

Requesting SOC review for suspicious PowerShell execution on endpoint `[HOSTNAME]`.

## Affected Asset

- Hostname:
- User:
- Timestamp:
- Severity:

## Evidence

- Parent process:
- Process name:
- Command line:
- File path:
- Destination IP/URL:
- Related Event ID:

## Concern

The activity appears suspicious due to:

- PowerShell launched by unusual parent process
- Encoded command or execution policy bypass
- External download activity
- Suspicious executable launched from user profile or Temp directory
- Possible persistence or follow-on activity

## Requested Review

Please validate whether this activity indicates malware execution, persistence, credential access, or broader compromise.

## Actions Already Recommended

- Preserve logs
- Confirm authorised activity
- Consider endpoint isolation
- Review related email and attachment activity
- Search for related indicators across other endpoints
