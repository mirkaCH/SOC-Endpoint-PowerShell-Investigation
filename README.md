# SOC Endpoint PowerShell Investigation

**Author:** Miroslawa Chatys  
**Target role:** SOC Support Specialist / Junior SOC Analyst  
**Focus:** Endpoint security, Windows Event ID 4688, suspicious PowerShell, phishing-led malware execution, SIEM-style investigation, ticket triage, partner communication, SOC escalation, and incident documentation.

## Project Summary

This GitHub-ready project demonstrates how a SOC Support Specialist or Junior SOC Analyst can triage a partner ticket involving suspicious PowerShell execution on a Windows endpoint.

The project uses simulated logs and documentation to show a realistic workflow: reviewing alert evidence, identifying suspicious process behaviour, asking for missing context, recommending containment steps, documenting the ticket, and escalating to SOC for deeper investigation.

## Scenario

A partner reports a suspicious PowerShell alert on a Windows workstation.

The affected user is `marketing_user`. PowerShell was launched shortly after the user opened an email attachment in Outlook. The command included suspicious indicators, including encoded PowerShell activity and an attempted external download. Shortly after, a suspicious executable was observed in the user profile directory.

This activity may indicate phishing-led malware execution or initial access followed by execution.

## What this project demonstrates

- Partner ticket acknowledgement and communication
- Endpoint alert triage workflow
- Windows Event ID 4688 process creation analysis
- Suspicious PowerShell command-line review
- Parent-child process chain investigation
- SIEM-style investigation using SPL and KQL
- Internal ticket notes and SOC escalation documentation
- Incident report writing
- MITRE ATT&CK mapping
- Containment and remediation recommendations
- Clear documentation suitable for SOC Support and Junior SOC Analyst roles

## Repository Structure

```text
data/                         Simulated endpoint, PowerShell, and network logs
queries/                      SPL and KQL investigation queries
reports/                      Incident report, ticket notes, SOC escalation, MITRE mapping
playbooks/                    Endpoint and PowerShell triage playbooks
templates/                    Partner response and escalation templates
diagrams/                     Mermaid incident flow diagram
screenshots/                  Portfolio screenshots
docs/                         Interview explanation guide
README.md                     Project overview
```

## Screenshots

### Simulated SOC Support Ticket Example
![Simulated SOC Support Ticket Example](screenshots/screenshot_01_endpoint_ticket_example.png)

### Endpoint Investigation Flow
![Endpoint Investigation Flow](screenshots/screenshot_02_endpoint_investigation_flow.png)

## Interview Explanation

This project shows how I would handle a SOC support ticket involving suspicious PowerShell activity on a Windows endpoint. I reviewed simulated Windows Event ID 4688 process creation logs, PowerShell activity, and endpoint network connections. I created SPL and KQL queries, ticket notes, partner-facing communication, an escalation summary, MITRE ATT&CK mapping, and a final incident report.

The purpose of the project is to demonstrate technical awareness, structured thinking, clear communication, and correct escalation to the SOC team.

## Disclaimer

All data is simulated for learning and portfolio purposes only. No real customer, employer, or production data is included.
