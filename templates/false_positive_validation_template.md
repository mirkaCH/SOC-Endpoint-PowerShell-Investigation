# False Positive Validation Template

## Partner Claim

Partner believes the alert may be related to authorised administrative activity.

## Information Required

Please provide:

1. Name of authorised tool or script.
2. Expected command line or process behaviour.
3. Approved time window.
4. Affected endpoints.
5. Expected user or service account.
6. Known file paths or hashes.
7. Change ticket or maintenance reference if available.

## Validation Approach

Compare partner context with:

- process name
- parent process
- command line
- file path
- user account
- timestamp
- network connections
- related alerts

## Decision

Do not close as false positive until the observed behaviour matches authorised activity and no suspicious indicators remain unexplained.
