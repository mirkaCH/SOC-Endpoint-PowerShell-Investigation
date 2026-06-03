# SOC Endpoint PowerShell Investigation - Project Documentation and Interview Guide

**Author:** Miroslawa Chatys  
**Target roles:** SOC Support Specialist / Junior SOC Analyst  
**Project type:** Simulated endpoint security investigation  
**Focus:** Windows Event ID 4688, suspicious PowerShell, endpoint triage, partner communication, SOC escalation, SPL/KQL queries, MITRE ATT&CK mapping, and incident documentation.

## 1. Project summary

This project demonstrates how I would triage a partner ticket involving suspicious PowerShell execution on a Windows endpoint. The case is simulated and uses no real customer data. The purpose is to show structured investigation, clear ticket documentation, safe communication with a partner, and correct escalation to a SOC team.

The simulated scenario starts with a suspicious PowerShell alert on a Windows workstation. The alert shows that PowerShell was launched after the affected user opened an email attachment in Outlook. The command line contains indicators often associated with malicious execution, including encoded or bypass-style PowerShell activity and a download attempt using a Windows living-off-the-land binary.

## 2. Scenario

A partner reports a suspicious PowerShell alert on endpoint `WIN-MKT-024`. The affected user is `marketing_user`. The process chain suggests that Outlook launched PowerShell shortly after the user opened a suspicious attachment. The activity includes command-line indicators such as `EncodedCommand`, `Bypass`, and a download attempt associated with `certutil`. A suspicious executable appears in a temporary location.

The main question from the partner is:

> Can you help confirm whether this is malicious or authorised activity and advise next steps?

## 3. What the project shows to an employer

This project shows that I understand how to approach an endpoint-related SOC support ticket. It demonstrates that I can:

- acknowledge a partner security concern professionally;
- identify the affected host, user, timestamp, parent process, child process, command line, and file path;
- recognise why Outlook launching PowerShell can be suspicious;
- understand why encoded PowerShell, execution policy bypass, and downloads from external locations require investigation;
- ask the partner for missing context, such as IT maintenance, authorised scripts, or expected software activity;
- recommend containment steps such as preserving logs, collecting hashes, reviewing network activity, and considering endpoint isolation;
- document the timeline and findings in ticket notes;
- escalate to the SOC when deeper investigation is required;
- map the activity to MITRE ATT&CK techniques;
- communicate technical findings in clear, non-alarmist language.

## 4. Repository structure

```text
data/                         Simulated endpoint and PowerShell logs
queries/                      SPL and KQL investigation queries
reports/                      Incident report, ticket notes, escalation summary, MITRE mapping
playbooks/                    Endpoint and PowerShell triage playbooks
templates/                    Partner response, SOC escalation, false positive validation templates
diagrams/                     Investigation flow diagram
screenshots/                  Portfolio screenshots
docs/                         Interview explanation and project documentation
README.md                     Main GitHub project page
```

## 5. Files included

### data/

The `data` folder contains simulated logs used for the investigation.

- `windows_process_creation_logs.csv` - simulated Windows Event ID 4688 process creation logs.
- `powershell_activity_logs.csv` - simulated PowerShell-related activity.
- `endpoint_network_connections.csv` - simulated outbound network connection logs.

These files show the evidence chain: Outlook activity, PowerShell execution, possible download behaviour, and suspicious executable activity.

### queries/

The `queries` folder contains investigation queries.

- `kql_suspicious_powershell_queries.md` - KQL examples for suspicious PowerShell and endpoint activity.
- `spl_suspicious_powershell_queries.md` - SPL examples for SIEM-style investigation.

These queries show how I would search for suspicious process chains, encoded PowerShell commands, downloads, and related endpoint activity.

### reports/

The `reports` folder contains the documentation layer.

- `ticket_notes.md` - structured SOC support ticket notes.
- `soc_escalation_summary.md` - what I would send internally to SOC.
- `incident_report.md` - final incident-style report.
- `mitre_attack_mapping.md` - mapped MITRE ATT&CK techniques.

### playbooks/

The `playbooks` folder contains step-by-step workflows.

- `suspicious_powershell_triage_playbook.md` - triage process for suspicious PowerShell.
- `endpoint_containment_playbook.md` - recommended containment actions.

### templates/

The `templates` folder contains reusable response templates.

- `partner_response_template.md` - clear partner-facing response.
- `soc_escalation_template.md` - internal SOC escalation format.
- `false_positive_validation_template.md` - questions to validate authorised activity.

### screenshots/

The `screenshots` folder includes visual evidence for the portfolio:

- `screenshot_01_endpoint_ticket_example.png` - simulated SOC support ticket screen.
- `screenshot_02_endpoint_investigation_flow.png` - endpoint investigation flow diagram.

## 6. Step-by-step workflow

### Step 1 - Acknowledge the ticket

I would first acknowledge the partner's concern and confirm that I will review the alert details. I would avoid guessing or making unsupported conclusions.

Example partner response:

> Thank you for reaching out. I understand the concern regarding the suspicious PowerShell alert. I will review the available details, including the affected endpoint, user account, timestamp, command line, parent process, and any related activity, and will provide recommended next steps.

### Step 2 - Review the evidence

I would review the available technical evidence:

- affected endpoint;
- affected user;
- event timestamp;
- Windows Event ID 4688;
- parent process;
- child process;
- command line;
- file path;
- network connections;
- related process activity.

For this project, the key evidence is the process chain:

```text
Outlook.exe -> powershell.exe -> certutil.exe -> suspicious executable
```

This is suspicious because user-facing applications such as Outlook should not normally launch PowerShell to download or execute content.

### Step 3 - Gather missing context

I would ask the partner for context before deciding whether the activity is malicious or authorised.

Key questions:

- Was any authorised IT maintenance running on this endpoint?
- Was a software deployment or remote management tool active at that time?
- Did the user open an email attachment shortly before the alert?
- Is the PowerShell command recognised by the IT team?
- Is the downloaded file known or approved?
- Are there similar alerts on other endpoints?

### Step 4 - Identify suspicious indicators

Indicators that increase concern include:

- PowerShell launched by Outlook;
- encoded or obfuscated PowerShell command;
- execution policy bypass;
- download activity from an external URL;
- executable written to a temporary folder;
- unknown file hash;
- suspicious network connections;
- multiple related detections on the same host.

### Step 5 - Recommend containment

If the activity is not authorised, I would recommend containment steps:

- preserve logs;
- do not delete evidence before investigation;
- collect file hash and file path;
- review network connections;
- check for related alerts;
- consider isolating the endpoint if active compromise is suspected;
- escalate to SOC for deeper investigation.

### Step 6 - Document the ticket

I would document the case clearly and chronologically, including:

- what the partner reported;
- what evidence was reviewed;
- what context was requested;
- what indicators were found;
- what actions were recommended;
- whether SOC escalation was performed;
- current status and next steps.

### Step 7 - Escalate to SOC

I would escalate when the activity is suspicious, unexplained, or potentially malicious. In this project, escalation is appropriate because the command-line behaviour and process chain could indicate phishing-led malware execution.

## 7. MITRE ATT&CK mapping

The activity can map to several MITRE ATT&CK techniques, depending on the final evidence:

- **T1059.001 - PowerShell:** suspicious command execution.
- **T1204.002 - User Execution: Malicious File:** user may have opened an email attachment.
- **T1105 - Ingress Tool Transfer:** possible download of a file from an external source.
- **T1027 - Obfuscated Files or Information:** encoded command or obfuscated execution.
- **T1053 / persistence-related techniques:** to be reviewed if follow-on activity creates scheduled tasks or persistence mechanisms.

## 8. Tools and skills demonstrated

This project demonstrates the following skills:

- Windows Event Log interpretation;
- Event ID 4688 process creation analysis;
- parent-child process chain review;
- suspicious PowerShell recognition;
- endpoint triage;
- SPL and KQL query writing;
- ticket documentation;
- partner communication;
- SOC escalation;
- MITRE ATT&CK mapping;
- incident report writing;
- use of simulated data in a safe portfolio project.

## 9. How to explain the project in 30 seconds

> This project is a simulated endpoint investigation focused on suspicious PowerShell execution. The scenario starts with a partner ticket about a Windows endpoint where Outlook appears to launch PowerShell after a user opened a suspicious email attachment. I created simulated Windows process logs, PowerShell activity logs, SPL and KQL queries, ticket notes, an internal SOC escalation summary, MITRE ATT&CK mapping, and a final incident report. The goal was to show how I would triage an endpoint alert, document findings, communicate with a partner, and escalate to SOC when deeper analysis is required.

## 10. How to explain the project in 2 minutes

> This project is a simulated SOC support and endpoint investigation case. The ticket starts with a suspicious PowerShell alert on a Windows endpoint used by a marketing user. The evidence suggests that Outlook launched PowerShell shortly after the user opened a suspicious attachment. The PowerShell command includes suspicious indicators such as encoded or bypass-style execution, and the activity appears to involve a download attempt using a Windows native tool.
>
> I structured the project like a real SOC support case. First, I documented the partner message and the key ticket details. Then I created simulated logs showing Windows Event ID 4688 process creation, PowerShell activity, and network connections. I wrote SPL and KQL queries to search for suspicious PowerShell commands, parent-child process chains, external downloads, and related endpoint activity.
>
> I also created ticket notes, a partner response template, a SOC escalation summary, a false positive validation template, a MITRE ATT&CK mapping, and a final incident report. The goal was to show that I can work through a ticket logically: acknowledge the issue, review the evidence, ask for missing context, identify suspicious indicators, recommend containment, document the timeline, and escalate to the SOC when deeper investigation is needed.
>
> The project uses only simulated data, so it is safe to share publicly on GitHub.

## 11. Interview Q&A

### Q1. Why did you create this project?

I created this project to demonstrate how I would approach an endpoint-related SOC support ticket. I wanted to show not only technical investigation, but also partner communication, ticket documentation, containment recommendations, and SOC escalation.

### Q2. What was suspicious in this case?

The most suspicious part was the process chain. Outlook launching PowerShell shortly after a user opened an attachment can indicate phishing-led execution. The PowerShell activity also included suspicious command-line indicators such as encoded or bypass-style execution and a download attempt.

### Q3. What would you check first?

I would check the affected host, affected user, timestamp, parent process, process name, command line, file path, event ID, and any related network activity. I would also confirm whether the activity was authorised IT maintenance or unexpected user activity.

### Q4. Why is Windows Event ID 4688 important?

Windows Event ID 4688 records process creation. It is useful because it can show what process was started, by which parent process, by which user, and with what command line. This helps identify suspicious execution chains such as Outlook launching PowerShell.

### Q5. Why would you escalate this to SOC?

I would escalate because the activity includes multiple suspicious indicators: Outlook launching PowerShell, suspicious command-line behaviour, possible download activity, and a suspicious executable. This requires deeper validation by SOC to confirm whether this is malicious, authorised, or a false positive.

### Q6. What containment would you recommend?

I would recommend preserving logs, collecting the file hash, reviewing related network connections, checking for other alerts on the same endpoint, confirming whether the activity was authorised, and considering endpoint isolation if active compromise is suspected.

### Q7. How would you explain this to a non-technical partner?

I would explain that a normal email application appeared to trigger a command-line tool used for system administration. That behaviour can be suspicious because attackers often abuse PowerShell to download or run malicious files. I would explain what was observed, why it matters, and what steps should be taken next.

### Q8. How do you know it is not a false positive?

I would not assume either way. I would validate with the partner whether any authorised IT task, script, software deployment, or remote management tool was running. If the activity matches authorised work, I would document it. If it does not match expected behaviour, I would escalate for deeper investigation.

## 12. Safe wording for interview

Use this wording if the interviewer asks whether the project used real data:

> All data in this project is simulated for learning and portfolio purposes. I created the scenario, logs, queries, documentation, and screenshots to demonstrate my investigation workflow without using any real customer or employer data.

## 13. Short phrases to memorise

- I would first acknowledge the partner's concern.
- I would review the available evidence before making a conclusion.
- I would avoid guessing and ask for missing context.
- I would check the parent-child process chain.
- Outlook launching PowerShell is suspicious and requires validation.
- I would recommend preserving logs and collecting the file hash.
- I would document the timeline, findings, and recommended actions.
- I would escalate to SOC if deeper investigation is required.

## 14. README screenshot section

Add this to your GitHub README if it is not already included:

```markdown
## Screenshots

### Simulated SOC Support Ticket
![Simulated SOC Support Ticket](screenshots/screenshot_01_endpoint_ticket_example.png)

### Endpoint Investigation Flow
![Endpoint Investigation Flow](screenshots/screenshot_02_endpoint_investigation_flow.png)
```

## 15. Disclaimer

All data, users, hosts, IP addresses, commands, logs, screenshots, and scenarios in this project are simulated for cybersecurity learning and portfolio demonstration. No real customer, employer, or production data is included.
