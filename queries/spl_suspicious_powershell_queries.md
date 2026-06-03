# SPL Queries: Suspicious PowerShell and Endpoint Investigation

## 1. Detect PowerShell launched by Outlook

```spl
index=endpoint sourcetype=windows:process EventCode=4688
(parent_process="OUTLOOK.EXE" OR ParentImage="*OUTLOOK.EXE")
(process_name="powershell.exe" OR NewProcessName="*powershell.exe")
| table _time hostname user parent_process process_name command_line severity
```

## 2. Detect encoded PowerShell commands

```spl
index=endpoint sourcetype=windows:process EventCode=4688
(process_name="powershell.exe" OR NewProcessName="*powershell.exe")
(command_line="*-EncodedCommand*" OR command_line="*-enc*" OR CommandLine="*-EncodedCommand*")
| table _time hostname user parent_process process_name command_line
```

## 3. Detect suspicious downloads using certutil

```spl
index=endpoint sourcetype=windows:process EventCode=4688
(process_name="certutil.exe" OR NewProcessName="*certutil.exe")
(command_line="*urlcache*" OR command_line="*http*")
| table _time hostname user parent_process process_name command_line
```

## 4. Detect suspicious executable from Temp directory

```spl
index=endpoint sourcetype=windows:process EventCode=4688
(process_path="*\\AppData\\Local\\Temp\\*" OR command_line="*\\AppData\\Local\\Temp\\*")
(process_name="*.exe" OR NewProcessName="*.exe")
| table _time hostname user parent_process process_name process_path command_line
```

## 5. Investigate process chain for affected host

```spl
index=endpoint hostname="WIN-MKT-024"
| sort _time
| table _time user parent_process process_name command_line destination_ip destination_port
```
