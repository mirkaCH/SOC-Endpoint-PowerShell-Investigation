# Interview Guide: SOC Endpoint PowerShell Investigation

## 30-Second Explanation

This project is a simulated endpoint investigation focused on suspicious PowerShell activity. The scenario starts with a partner ticket reporting that PowerShell was launched on a Windows workstation shortly after a user opened an email attachment. I reviewed simulated Windows Event ID 4688 process creation logs, PowerShell activity, and network connections. I documented the ticket, created SPL and KQL queries, prepared a SOC escalation summary, mapped the behaviour to MITRE ATT&CK, and wrote a final incident report.

## 2-Minute Explanation

This project demonstrates how I would handle a SOC support ticket involving suspicious PowerShell execution on a Windows endpoint.

The scenario involves a user from the marketing department who opened a suspicious email attachment. Shortly afterwards, Outlook launched PowerShell with an encoded command. The activity then showed certutil being used to download a file from an external IP address, followed by execution of a suspicious file from the user Temp directory and a registry Run key modification.

I treated this as suspicious because of the parent-child process chain and the command-line indicators. In a real environment, I would ask the partner whether any authorised IT maintenance was running, whether the user opened an attachment, and whether the executable was known. I would recommend preserving logs, considering endpoint isolation if active compromise is suspected, and escalating to SOC for deeper investigation.

The project includes simulated logs, SPL and KQL queries, ticket notes, partner response templates, a SOC escalation summary, a MITRE ATT&CK mapping, a playbook, and an incident report. It shows technical awareness, structured triage, clear documentation, partner communication, and correct escalation.

## What I Used

- Simulated Windows Event ID 4688 process creation logs
- Simulated PowerShell activity logs
- Simulated endpoint network connection logs
- SPL-style queries
- KQL-style queries
- MITRE ATT&CK mapping
- Markdown documentation
- Mermaid incident flow diagram
- Simulated SOC ticket screenshot

## What I Would Say if Asked Why I Escalated

I would escalate because the activity included several suspicious indicators: PowerShell launched by Outlook, encoded command usage, ExecutionPolicy Bypass, certutil download activity, an executable running from the Temp directory, and a possible persistence attempt. These indicators suggest that deeper SOC validation is required before concluding whether the activity is malicious or a false positive.

## What This Project Shows

This project shows that I can understand endpoint alerts, review process creation evidence, identify suspicious PowerShell patterns, ask for missing partner context, document ticket notes, recommend containment, and escalate appropriately to SOC.
