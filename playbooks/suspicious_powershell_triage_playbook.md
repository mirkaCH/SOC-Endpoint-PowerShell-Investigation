# Playbook: Suspicious PowerShell Triage

## Purpose

This playbook outlines how to triage a suspicious PowerShell alert in a SOC Support or Junior SOC Analyst context.

## Step 1: Acknowledge the Ticket

Confirm receipt and explain that alert evidence will be reviewed.

## Step 2: Review Core Alert Details

Collect:

- affected endpoint
- affected user
- timestamp
- parent process
- process name
- command line
- file path
- severity
- related alerts

## Step 3: Review Suspicious Indicators

Look for:

- `-EncodedCommand`
- `-ExecutionPolicy Bypass`
- `-NoProfile`
- download commands
- execution from Temp or Downloads
- unusual parent process such as Outlook, Word, Excel, browser
- network connections to unknown IPs
- persistence changes

## Step 4: Ask for Partner Context

Ask:

- Was this authorised IT activity?
- Was the user opening an email attachment?
- Is the executable known?
- Are other endpoints affected?
- Has the endpoint been isolated?

## Step 5: Recommend Containment

Depending on risk:

- preserve logs
- isolate endpoint
- block suspicious destination
- review email source
- collect file hash
- search environment for related indicators

## Step 6: Escalate to SOC

Escalate if:

- activity is unexplained
- encoded PowerShell is used
- external download occurred
- suspicious executable ran
- persistence was attempted
- multiple endpoints are affected
