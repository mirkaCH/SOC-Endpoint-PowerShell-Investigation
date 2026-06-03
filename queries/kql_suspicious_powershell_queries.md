# KQL Queries: Suspicious PowerShell and Endpoint Investigation

## 1. PowerShell launched by Outlook

```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "OUTLOOK.EXE"
| where FileName =~ "powershell.exe"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## 2. Encoded PowerShell command

```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where ProcessCommandLine has_any ("-EncodedCommand", "-enc", "ExecutionPolicy Bypass", "NoProfile")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## 3. Certutil external download

```kql
DeviceProcessEvents
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("urlcache", "http", "https", "-split", "-f")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## 4. Executable launched from Temp

```kql
DeviceProcessEvents
| where FolderPath has @"\AppData\Local\Temp\"
| where FileName endswith ".exe"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, FolderPath, ProcessCommandLine
```

## 5. Network activity from suspicious process

```kql
DeviceNetworkEvents
| where DeviceName == "WIN-MKT-024"
| where InitiatingProcessFileName in~ ("powershell.exe", "certutil.exe", "update.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
```
