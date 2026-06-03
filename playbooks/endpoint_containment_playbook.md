# Endpoint Containment Playbook

## When to Consider Endpoint Isolation

Consider endpoint isolation when:

- suspicious executable was launched
- malware execution is suspected
- endpoint is communicating with suspicious external IPs
- persistence was attempted
- user account or endpoint appears actively compromised

## Containment Actions

1. Preserve evidence and logs.
2. Avoid deleting files before SOC review unless directed by procedure.
3. Isolate the endpoint if active compromise is suspected.
4. Block suspicious URLs/IPs where appropriate.
5. Reset affected user password if credential exposure is possible.
6. Search for same file hash, command line, and destination IP across other endpoints.
7. Document all actions and decisions in the ticket.

## Communication Note

Containment recommendations should be clear, calm, and factual. Avoid unsupported conclusions and explain what is confirmed versus what requires SOC validation.
