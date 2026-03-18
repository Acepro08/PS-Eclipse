 PS Eclipse
 
**Platform:** TryHackMe  
**Category:** SIEM Investigation | Ransomware Analysis | Windows Forensics  

---

## Scenario

As a SOC Analyst at **TryNotHackMe**, a Managed Security Service Provider (MSSP), a customer submitted a ticket reporting anomalous file extensions on **Keegan's machine** on **Monday, May 16th, 2022**. The machine remained operational but the client suspected a ransomware attempt had occurred.

**Task:** Investigate events in Splunk to determine what happened on Keegan's device, identify the malware, and extract all relevant IOCs.

---

## Environment Details

| Field | Value |
|-------|-------|
| **Host** | `DESKTOP-TBV8NEF` |
| **User** | `keegan` |
| **Log Source** | `WinEventLog:Microsoft-Windows-Sysmon/Operational` |
| **Incident Date** | 2022-05-16 |

---

## Tools Used

| Tool | Purpose |
|------|---------|
| **Splunk Enterprise** | Log ingestion, SPL querying, event correlation |
| **CyberChef** | URL defanging |
| **VirusTotal** | Hash-based threat intelligence |

---

## Investigation Process

### Step 1 — Scope Keegan's Activity
I filtered Sysmon EventCode=1 (Process Creation) events scoped to Keegan's account to establish a baseline of activity on the day of the incident:

```spl
* User="DESKTOP-TBV8NEF\\keegan" EventCode=1
```
<img width="1835" height="951" alt="Screenshot 2026-03-17 215157" src="https://github.com/user-attachments/assets/da76307b-9641-4f3a-8f28-c394710d0fc1" />

**Result: 30 events across 2 pages**

The first event immediately surfaced suspicious activity — `schtasks.exe` being invoked with `OUTSTANDING_GUTTER.exe` as the task name, spawned by an encoded PowerShell command.

---

### Step 2 — Identify the Suspicious Binary
Reviewing the process creation events confirmed a suspicious binary had been downloaded and staged on the endpoint:
<img width="1833" height="948" alt="Screenshot 2026-03-17 215247" src="https://github.com/user-attachments/assets/05d4e69a-f8b5-4316-ba6a-5c7bb95eefc0" />

<img width="927" height="917" alt="Screenshot 2026-03-18 114423" src="https://github.com/user-attachments/assets/092954d6-846d-4451-a464-4c2b440814da" />

**Binary name:** `OUTSTANDING_GUTTER.exe`  
**Staged path:** `C:\Windows\Temp\COUTSTANDING_GUTTER.exe`

The all-caps compound word filename is consistent with procedurally generated malware names designed to evade static signature detection.

---

### Step 3 — Identify the Download URL
The parent PowerShell process contained a Base64-encoded command. Reviewing the network events and encoded command context revealed the delivery URL:

**Input (CyberChef):** `http://886e-181-215-214-32.ngrok.io`  
**Defanged output:** `hxxp[://]886e-181-215-214-32[.]ngrok[.]io`

<img width="927" height="917" alt="Screenshot 2026-03-18 114423" src="https://github.com/user-attachments/assets/f6118990-921f-48d3-99b9-eac42ea84c84" />

<img width="1835" height="901" alt="Screenshot 2026-03-17 215654" src="https://github.com/user-attachments/assets/99490d68-a71d-4e65-aeae-72d6159c2f07" />

The adversary used **ngrok** — a legitimate reverse proxy and tunnelling service — to serve the malicious binary. This routes traffic through `ngrok.io`, a trusted domain, bypassing URL reputation filters.

---

### Step 4 — Identify the Download Mechanism
The Sysmon event detail confirmed the Windows executable responsible for the download:

| Field | Value |
|-------|-------|
| **Image** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| **ParentImage** | `C:\Windows\System32\cmd.exe` |
| **ParentProcessId** | `9028` |
| **User** | `DESKTOP-TBV8NEF\keegan` |

<img width="1839" height="944" alt="Screenshot 2026-03-17 215721" src="https://github.com/user-attachments/assets/508a6192-00e7-40cc-b6de-1dc9b0295d63" />

PowerShell was launched from `cmd.exe` with `-exec bypass -enc` flags — execution policy bypass and a Base64-encoded payload, a standard living-off-the-land delivery technique.

**PowerShell file hashes (verified):**

| Hash | Value |
|------|-------|
| SHA1 | `36C5D12033B2EAF251BAE61C00690FFB17FDDC87` |
| MD5 | `CDA48FC75952AD12D99E526D0B6BF70A` |
| SHA256 | `908B64B1971A979C7E3E8CE4621945CBA84854CB98D76367B791A6E22B5F6D53` |

---

### Step 5 — Privilege Escalation via Scheduled Task
The encoded PowerShell command invoked `schtasks.exe` to register the binary as a scheduled task running as SYSTEM:
<img width="1841" height="951" alt="Screenshot 2026-03-17 223555" src="https://github.com/user-attachments/assets/6cbbacfd-cbc9-4d10-84e8-a10d3c96cb5b" />

```
"C:\Windows\system32\schtasks.exe" /Create /TN OUTSTANDING_GUTTER.exe /TR C:\Windows\Temp\COUTSTANDING_GUTTER.exe /SC ONEVENT /EC Application /MO *[System/EventID=777] /RU SYSTEM /f
```

| Parameter | Value | Purpose |
|-----------|-------|---------|
| `/TN` | `OUTSTANDING_GUTTER.exe` | Task name |
| `/TR` | `C:\Windows\Temp\COUTSTANDING_GUTTER.exe` | Binary to execute |
| `/SC ONEVENT` | Application log trigger | Runs on event |
| `/MO` | `*[System/EventID=777]` | Triggers on EventID 777 |
| `/RU SYSTEM` | `NT AUTHORITY\SYSTEM` | Executes as SYSTEM |
| `/f` | Force | Overwrites existing task without prompt |

---

### Step 6 — Execute Binary with SYSTEM Privileges
The task was triggered immediately after creation:
<img width="1837" height="927" alt="Screenshot 2026-03-17 223520" src="https://github.com/user-attachments/assets/5767f1d3-2a95-4f83-a0c3-c7d24fd2442b" />

```
"C:\Windows\system32\schtasks.exe" /Run /TN OUTSTANDING_GUTTER.exe
```

**Permissions the binary ran as:** `NT AUTHORITY\SYSTEM`

Running as SYSTEM grants unrestricted access to all local resources, enabling the ransomware to encrypt files without restriction.

---

### Step 7 — C2 Callback
Sysmon EventCode=22 (DNS Query) captured the binary resolving its C2 address after execution:
<img width="1841" height="953" alt="Screenshot 2026-03-17 223652" src="https://github.com/user-attachments/assets/53709ffc-6dad-4ddb-bdc6-1c4cb7af901f" />

| Field | Value |
|-------|-------|
| **EventCode** | `22` (DNS Query) |
| **Image** | `C:\Windows\Temp\OUTSTANDING_GUTTER.exe` |
| **QueryName** | `9030-181-215-214-32.ngrok.io` |
| **QueryResults** | `::ffff:3.22.30.40` |
| **User** | `NT AUTHORITY\SYSTEM` |

**Defanged C2 address:** `hxxp[://]9030-181-215-214-32[.]ngrok[.]io`

A separate ngrok subdomain from the delivery URL — consistent with multi-stage infrastructure separating the delivery server from the active C2 server.

---

### Step 8 — Malicious PowerShell Script Downloaded
Sysmon EventCode=23 (File Delete Archived) captured a PowerShell script that was written to disk and subsequently deleted — Sysmon preserved a copy in the archive:
<img width="1841" height="946" alt="Screenshot 2026-03-17 224259" src="https://github.com/user-attachments/assets/eb0df7eb-2000-493b-95a5-fafe69ab8b37" />

| Field | Value |
|-------|-------|
| **EventCode** | `23` (File Delete Archived) |
| **Image** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| **TargetFilename** | `C:\Windows\Temp\script.ps1` |
| **User** | `NT AUTHORITY\SYSTEM` |
| **Archived** | `true` |

**Script file hashes:**

| Hash | Value |
|------|-------|
| SHA1 | `E0AFCF804394ABD43AD4723A0FEB147F10E589CD` |
| MD5 | `3EBAB71CB71CA5C475202F401DE008C8` |
| SHA256 | `E5429F2E44990B3D4E249C566FBF19741E671C0E40B809F87248D9EC9114BEF9` |

The generic filename `script.ps1` was deliberate obfuscation — named to appear as a routine administrative script.

---

### Step 9 — VirusTotal Confirms True Identity
Submitting the SHA256 hash of `script.ps1` to VirusTotal revealed its actual identity:
<img width="1835" height="950" alt="Screenshot 2026-03-17 224738" src="https://github.com/user-attachments/assets/0a781cde-a34b-47b7-bef6-1dd66dcc9a62" />

| Field | Value |
|-------|-------|
| **Filename** | `BlackSun.ps1` |
| **Detection ratio** | `31/54` security vendors flagged as malicious |
| **Community score** | `-159` |
| **Threat label** | `ransomware.blacksun/powershell` |
| **Threat categories** | Ransomware, Trojan, Worm |
| **Family labels** | `blacksun`, `powershell`, `psransom` |

**True script name:** `blacksun.ps1`

---

### Step 10 — Ransom Note Dropped
Sysmon EventCode=11 (File Create) confirmed the ransom note was written to disk by PowerShell running as SYSTEM:
<img width="1842" height="947" alt="Screenshot 2026-03-17 225511" src="https://github.com/user-attachments/assets/fe1805df-fedf-4889-9ff7-9c4c9ffd44c6" />

| Field | Value |
|-------|-------|
| **EventCode** | `11` (File Create) |
| **Image** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| **TargetFilename** | `C:\Users\keegan\Downloads\vasg6b0wmw029hd\BlackSun_README.txt` |
| **CreationUtcTime** | `2022-05-16 13:39:30.399` |
| **User** | `NT AUTHORITY\SYSTEM` |

The ransom note was placed in a randomly generated subdirectory (`vasg6b0wmw029hd`) under Keegan's Downloads folder — consistent with BlackSun's per-infection directory generation behaviour.

---

### Step 11 — Desktop Wallpaper Replaced
One second later, a second EventCode=11 captured the wallpaper image being written:
<img width="1838" height="950" alt="Screenshot 2026-03-17 225644" src="https://github.com/user-attachments/assets/3e36a001-00bf-448e-bb05-d314f7024205" />

| Field | Value |
|-------|-------|
| **EventCode** | `11` (File Create) |
| **Image** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| **TargetFilename** | `C:\Users\Public\Pictures\blacksun.jpg` |
| **CreationUtcTime** | `2022-05-16 13:39:31.514` |
| **User** | `NT AUTHORITY\SYSTEM` |

Written to `C:\Users\Public\Pictures\` to ensure the wallpaper replacement persists regardless of which user session is active.

---

## Key Findings Summary

| # | Question | Answer |
|---|---------|--------|
| 1 | Suspicious binary name | `OUTSTANDING_GUTTER.exe` |
| 2 | Binary download URL | `hxxp[://]886e-181-215-214-32[.]ngrok[.]io` |
| 3 | Windows executable used to download | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 4 | Scheduled task creation command | `schtasks.exe /Create /TN OUTSTANDING_GUTTER.exe /TR C:\Windows\Temp\COUTSTANDING_GUTTER.exe /SC ONEVENT /EC Application /MO *[System/EventID=777] /RU SYSTEM /f` |
| 5 | Permissions binary ran as | `NT AUTHORITY\SYSTEM` |
| 6 | Command to execute with elevated privileges | `schtasks.exe /Run /TN OUTSTANDING_GUTTER.exe` |
| 7 | C2 server address | `hxxp[://]9030-181-215-214-32[.]ngrok[.]io` |
| 8 | PowerShell script name (obfuscated) | `script.ps1` |
| 9 | Actual name of malicious script | `blacksun.ps1` |
| 10 | Ransom note full path | `C:\Users\keegan\Downloads\vasg6b0wmw029hd\BlackSun_README.txt` |
| 11 | Wallpaper image full path | `C:\Users\Public\Pictures\blacksun.jpg` |

**Verdict: ✅ CONFIRMED RANSOMWARE — BlackSun ransomware deployed on DESKTOP-TBV8NEF with SYSTEM-level execution**

---

## Attack Flow Reconstruction

```
Adversary
    │
    ▼
[Delivery — User: keegan, Host: DESKTOP-TBV8NEF]
cmd.exe → powershell.exe -exec bypass -enc <base64>
    └──▶ Downloads OUTSTANDING_GUTTER.exe
              from hxxp[://]886e-181-215-214-32[.]ngrok[.]io
              staged to C:\Windows\Temp\COUTSTANDING_GUTTER.exe
    │
    ▼
[Privilege Escalation]
schtasks.exe /Create → /RU SYSTEM → triggered on EventID=777
    │
    ▼
[Execution]
schtasks.exe /Run /TN OUTSTANDING_GUTTER.exe
Running as: NT AUTHORITY\SYSTEM
    │
    ▼
[C2 Callback]
OUTSTANDING_GUTTER.exe → DNS query → 9030-181-215-214-32.ngrok.io
                                       resolved: ::ffff:3.22.30.40
    │
    ▼
[Ransomware Payload]
powershell.exe downloads and executes script.ps1 (blacksun.ps1)
    ├──▶ Files encrypted with anomalous extensions
    ├──▶ Ransom note: C:\Users\keegan\Downloads\vasg6b0wmw029hd\BlackSun_README.txt
    └──▶ Wallpaper: C:\Users\Public\Pictures\blacksun.jpg
```

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|--------|-----------|-----|---------|
| Execution | Command & Scripting Interpreter: PowerShell | T1059.001 | PowerShell with `-exec bypass -enc` used throughout the attack chain |
| Defense Evasion | Obfuscated Files or Information | T1027 | Base64-encoded PowerShell payload |
| Defense Evasion | Masquerading | T1036 | `script.ps1` named to appear as a routine script |
| Privilege Escalation | Scheduled Task/Job: Scheduled Task | T1053.005 | `schtasks.exe /Create` with `/RU SYSTEM` |
| Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 | Task persists binary execution on EventID=777 trigger |
| Command & Control | Application Layer Protocol: HTTP | T1071.001 | C2 callback over HTTP via ngrok |
| Defense Evasion | Proxy: External Proxy | T1090.002 | ngrok tunnelling used for both delivery and C2 |
| Impact | Data Encrypted for Impact | T1486 | Files encrypted with anomalous extensions (BlackSun) |
| Impact | Defacement: Internal Defacement | T1491.001 | Desktop wallpaper replaced with `blacksun.jpg` |

---

## Indicators of Compromise (IOCs)

| Type | Value |
|------|-------|
| Binary | `OUTSTANDING_GUTTER.exe` |
| Binary path | `C:\Windows\Temp\COUTSTANDING_GUTTER.exe` |
| Script (obfuscated name) | `script.ps1` |
| Script (actual name) | `blacksun.ps1` |
| Script SHA256 | `E5429F2E44990B3D4E249C566FBF19741E671C0E40B809F87248D9EC9114BEF9` |
| Delivery URL | `hxxp[://]886e-181-215-214-32[.]ngrok[.]io` |
| C2 URL | `hxxp[://]9030-181-215-214-32[.]ngrok[.]io` |
| Resolved C2 IP | `3[.]22[.]30[.]40` |
| Scheduled task name | `OUTSTANDING_GUTTER.exe` |
| Ransom note | `C:\Users\keegan\Downloads\vasg6b0wmw029hd\BlackSun_README.txt` |
| Wallpaper | `C:\Users\Public\Pictures\blacksun.jpg` |
| Host | `DESKTOP-TBV8NEF` |

---


## Lessons Learned

- **ngrok tunnelling** bypasses URL and IP reputation filters by routing traffic through a trusted domain. Any `ngrok.io` connection in an enterprise environment where ngrok has no legitimate business use should be treated as a high-priority alert.
- **PowerShell with `-exec bypass -enc`** is one of the most common attacker patterns in Windows environments. These flags in combination warrant immediate investigation regardless of the parent process.
- **Schtasks `/RU SYSTEM`** is a reliable privilege escalation indicator. Legitimate applications rarely create SYSTEM-level scheduled tasks — this combination should be hunted proactively.
- **Sysmon EventCode=23** (File Delete Archived) is invaluable for recovering malicious scripts that delete themselves after execution. Without Sysmon archiving, `script.ps1` would have been unrecoverable.
- **Hash-based VirusTotal lookups** reveal the true identity of files even when their names are obfuscated — `script.ps1` was identified as `blacksun.ps1` (31/54 detections) solely through its SHA256 hash.
- **Randomly named subdirectories** under `Downloads` are a behavioural ransomware indicator — hunting for file creation events matching this pattern can surface ransomware deployments before encryption completes.
