# ADVANCED SOC OPERATIONS PLAYBOOK
## Scenario-Based Threat Investigation, Detection Engineering and Incident Response

**Version:** 2.0  
**Environment:** Kali Linux Purple · Windows 10 · Microsoft Defender XDR · Wireshark · PowerShell  
**Level:** Advanced beginner to junior SOC analyst  
**Purpose:** Develop the investigation skills required to identify, analyse, document and escalate security incidents.

---

# 1. HOW TO APPROACH AN INCIDENT

A SOC analyst does not simply run commands and look for something suspicious. Every investigation should answer five questions:

1. **What happened?** Identify the activity.
2. **Where did it happen?** Identify the affected device, account, application or network.
3. **When did it happen?** Establish a reliable timeline.
4. **How did it happen?** Identify the likely sequence and contributing weaknesses.
5. **What was affected?** Determine the scope and potential business impact.

## 1.1 Understand the attack lifecycle

| Stage | Attacker's objective | What a SOC analyst investigates |
|---|---|---|
| Reconnaissance | Learn about the target | Scanning, exposed services, unusual DNS activity |
| Initial access | Obtain an entry point | Authentication logs, external connections |
| Execution | Run code or commands | Process creation, PowerShell activity |
| Persistence | Maintain access | New services, scheduled tasks, account changes |
| Privilege escalation | Obtain greater permissions | Group membership, privileged logons |
| Discovery | Understand the environment | Process, user, host and network discovery |
| Lateral movement | Reach other systems | Remote logons, SMB and remote management |
| Command and control | Communicate with external infrastructure | DNS, network connections, proxy and firewall logs |
| Collection | Gather useful information | File access, archive creation, unusual processes |
| Exfiltration | Remove information from the environment | Outbound traffic, unusual transfer patterns |

**Important:** These are investigative categories, not a mandatory sequence. Real incidents may skip stages, repeat stages or involve several systems simultaneously.

# 2. LAB ARCHITECTURE AND BASELINE

## 2.1 Your environment

| Component | Purpose |
|---|---|
| Kali Linux Purple | Network observation and controlled testing |
| Windows 10 | Endpoint under investigation |
| Microsoft Defender XDR | Endpoint detection and investigation |
| Wireshark | Packet-level analysis |
| PowerShell | Windows investigation and evidence collection |
| Sysmon | Detailed Windows telemetry, if configured |

Use an isolated VirtualBox internal or host-only network. Do not scan public systems or devices you do not own or have explicit permission to test.

## 2.2 Establish your baseline

Before investigating an incident, establish what normal activity looks like.

### Kali — identify the network environment

```bash
ip -br addr
ip route
cat /etc/resolv.conf
ss -tulpen
```

**What you are investigating:**

- Which interfaces are active?
- What IP address belongs to Kali?
- What is the default gateway?
- Which DNS resolver is configured?
- Which services are listening?

### Windows — establish endpoint identity

Run PowerShell:

```powershell
hostname
whoami
Get-Date
ipconfig /all
Get-NetIPConfiguration
Get-NetTCPConnection
```

### Record the baseline

Document:

- Hostname
- IP address
- Logged-in user
- Network interface
- DNS server
- Default gateway
- Listening services
- Established network connections

**Why this matters:** You cannot confidently identify abnormal behaviour without understanding the normal environment first.

---

# 3. SCENARIO ONE — NETWORK RECONNAISSANCE

## Incident briefing

A workstation is generating unusual network activity. The security team wants to determine whether the activity is consistent with normal network administration or reconnaissance.

### Attacker perspective

The general objective of reconnaissance is to understand the target environment.

An attacker may be interested in:

- Which systems are active.
- Which services are exposed.
- Which operating systems are present.
- Which systems may be more valuable targets.

Reconnaissance does not prove that a system has been compromised.

## Stage A — Prepare the investigation

On Kali:

```bash
ip -br addr
ip route
```

On Windows:

```powershell
hostname
ipconfig
Get-NetTCPConnection -State Listen
```

Record the Windows lab IP address. Use that address only for the authorised lab investigation.

## Stage B — Controlled network discovery

From Kali, perform a limited TCP connection and service-identification check against your own Windows lab machine:

```bash
nmap -sT -sV <WINDOWS-LAB-IP>
```

Save the output:

```bash
nmap -sT -sV <WINDOWS-LAB-IP> -oN reconnaissance-report.txt
```

### What the commands mean

| Command | Purpose |
|---|---|
| `-sT` | Uses TCP connect scanning |
| `-sV` | Attempts to identify service versions |
| `-oN` | Saves results in normal text format |

This is a controlled lab activity. It does not reproduce a full intrusion or establish that any discovered service is vulnerable.

## Stage C — Investigate from Windows

```powershell
Get-NetTCPConnection |
Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State
```

Check running processes:

```powershell
Get-Process |
Select-Object ProcessName, Id, Path
```

### Questions for the analyst

1. Did the endpoint receive connections from the Kali VM?
2. Which ports were contacted?
3. Were the connections accepted or unsuccessful?
4. Was the activity consistent with the lab exercise?
5. Was there any associated process activity?
6. Did the activity occur within the expected time window?

## Stage D — Defender XDR investigation

If Windows is onboarded and the relevant telemetry is available, use:

```kusto
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIP == "<KALI-LAB-IP>"
| project Timestamp, DeviceName, ActionType,
          LocalIP, LocalPort, RemoteIP,
          RemotePort, Protocol, InitiatingProcessFileName
| order by Timestamp desc
```

### Interpret the results

- `Timestamp`: When the event occurred.
- `DeviceName`: Which endpoint generated the event.
- `ActionType`: The recorded network action.
- `LocalIP`: The endpoint's local address.
- `RemoteIP`: The other endpoint's address.
- `RemotePort`: The destination port.
- `InitiatingProcessFileName`: The process associated with the network activity.

### Final task

Write a short reconnaissance investigation report containing:

- Source device.
- Destination device.
- Observed ports.
- Time of activity.
- Relevant network evidence.
- Whether the activity was authorised.
- Your assessment and confidence level.

**Expected outcome:** You should be able to distinguish authorised network discovery from unexplained scanning activity. A scan alone is not proof of compromise.

---

# 4. SCENARIO TWO — IDENTITY AND AUTHENTICATION INVESTIGATION

## Incident briefing

An organisation receives an alert about repeated unsuccessful authentication attempts followed by a successful login.

### Attacker perspective

The objective may be to gain access to a valid account.

Identity-related incidents can involve:

- Stolen credentials.
- Password reuse.
- Phishing.
- Compromised third-party accounts.
- Misconfigured authentication controls.

The important investigative question is not simply whether failed logins occurred. It is whether the sequence, source, account and subsequent activity indicate a genuine compromise.

## Stage A — Establish account context

On Windows:

```powershell
whoami
whoami /groups
Get-LocalUser
```

Identify local accounts and their enabled status:

```powershell
Get-LocalUser |
Select-Object Name, Enabled, LastLogon
```

## Stage B — Review authentication events

Windows Security event log:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
    StartTime = (Get-Date).AddHours(-24)
} | Select-Object TimeCreated, Id, Message
```

### Important event IDs

| Event ID | Meaning |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4648 | Logon attempted using explicit credentials |
| 4672 | Special privileges assigned to a new logon |
| 4720 | User account created |
| 4728 | Member added to a security-enabled global group |
| 4732 | Member added to a security-enabled local group |

**Important:** These events depend on the relevant Windows audit policies and logging configuration. An absent event does not automatically prove that an activity did not occur.

## Stage C — Safe simulation

Use an authorised test account in your isolated lab.

1. Record the test account name.
2. Record the current time.
3. Perform one deliberately unsuccessful manual sign-in using an incorrect test password.
4. Perform a successful sign-in using the correct test credentials.
5. Review the resulting Windows Security events.

Do not automate password attempts or test credentials against real accounts.

## Stage D — Investigate with Defender XDR

```kusto
DeviceLogonEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
          ActionType, RemoteIP, LogonType,
          FailureReason
| order by Timestamp desc
```

### Analytical questions

- Is the account expected to log in from this device?
- Is the source IP address known?
- Were failures followed by a success?
- Did the account access additional systems?
- Was privileged access involved?
- Does the activity match the user's normal working pattern?

### Advanced correlation

A successful login following failed attempts is not automatically malicious.

You need additional context:

- Source location and device.
- User's normal activity.
- Authentication method.
- Whether MFA was used.
- Whether the account accessed sensitive resources.
- Whether there were subsequent unusual processes or network connections.

### Final task

Produce an identity investigation timeline. Include the account, device, source IP, authentication events and subsequent activity.

**Expected outcome:** You should be able to investigate suspicious authentication patterns without incorrectly classifying every failed login as an account compromise.

---

# 5. SCENARIO THREE — SUSPICIOUS PROCESS EXECUTION

## Incident briefing

An endpoint detection alert reports an unusual process. The SOC analyst needs to determine whether the process is legitimate, suspicious or potentially malicious.

### Attacker perspective

After obtaining an initial foothold, an attacker may attempt to execute commands or programs on a compromised endpoint.

The investigation should establish:

- Which process started.
- Which user started it.
- Which parent process launched it.
- When it executed.
- Whether it created files.
- Whether it communicated with another system.

## Stage A — Establish the process baseline

```powershell
Get-Process |
Select-Object ProcessName, Id, CPU, Path
```

Inspect process details:

```powershell
Get-CimInstance Win32_Process |
Select-Object Name, ProcessId, ParentProcessId,
              ExecutablePath, CommandLine
```

### Why parent processes matter

Processes commonly create other processes.

For example:

- An application may launch a browser.
- A terminal may launch a script interpreter.
- An installer may launch a service process.

The parent-child relationship provides context. An unusual parent-child combination may deserve investigation, but it is not proof of malicious activity.

## Stage B — Safe simulation

Create a harmless text file and open Notepad:

```powershell
New-Item -Path "$env:TEMP\SOC-Lab" -ItemType Directory -Force
Set-Content -Path "$env:TEMP\SOC-Lab\test.txt" -Value "SOC investigation exercise"
Start-Process notepad.exe
```

This generates ordinary endpoint activity for investigation.

## Stage C — Review process creation logs

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
    StartTime = (Get-Date).AddHours(-2)
} | Select-Object TimeCreated, Message
```

Event 4688 records process creation when the relevant audit policy is enabled. Command-line details require additional policy configuration.

If Sysmon is installed and configured, review process creation events in its operational log:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddHours(-2)
} | Select-Object TimeCreated, Message
```

Sysmon Event ID 1 records process creation.

## Stage D — Defender XDR investigation

```kusto
DeviceProcessEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by Timestamp desc
```

### What to look for

- Unexpected executable locations.
- Unusual parent-child relationships.
- Unexpected script interpreters.
- Processes running under unexpected accounts.
- Unusual command-line arguments.
- Processes followed by suspicious network connections.

### Final task

Build a process execution timeline.

Your report must explain:

1. The process involved.
2. The parent process.
3. The account context.
4. The execution time.
5. Associated file activity.
6. Associated network activity.
7. Why the behaviour is normal or suspicious.

**Expected outcome:** You should be able to explain process ancestry and correlate endpoint activity with network telemetry.

---

# 6. SCENARIO FOUR — DNS AND COMMAND-AND-CONTROL INVESTIGATION

## Incident briefing

An endpoint is communicating with a domain that the security team does not recognise.

The objective is to determine whether the DNS and network activity is consistent with normal application behaviour or potentially suspicious external communication.

### Attacker perspective

Command-and-control (C2) describes communication between an attacker-controlled system and an affected environment.

At a conceptual level, this communication may be used to:

- Receive instructions.
- Report endpoint status.
- Coordinate activity.
- Support further actions.

Common communication channels include DNS, HTTP and HTTPS.

The presence of DNS or HTTPS traffic is normal. The analyst must identify unusual patterns rather than treating ordinary protocols as inherently malicious.

## Stage A — Capture DNS traffic

On Kali, identify the active interface:

```bash
ip -br addr
```

Start a DNS capture:

```bash
sudo tcpdump -i <INTERFACE> -nn 'port 53'
```

In a separate terminal, generate a normal DNS lookup:

```bash
nslookup example.com
```

Save a short capture:

```bash
sudo tcpdump -i <INTERFACE> -nn -c 30 'port 53' -w dns-lab.pcap
```

## Stage B — Analyse in Wireshark

Open the capture:

```bash
wireshark dns-lab.pcap
```

Useful display filters:

```text
dns
```

```text
dns.flags.response == 0
```

```text
dns.flags.response == 1
```

```text
dns.qry.type == 1
```

### Investigative questions

- Which device generated the query?
- What domain was requested?
- What response was returned?
- Was the query successful?
- Was the domain expected?
- Was the endpoint making repeated requests?
- Did the DNS activity precede an unusual network connection?

## Stage C — Defender XDR investigation

```kusto
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemotePort == 53
| project Timestamp, DeviceName, RemoteIP,
          RemotePort, ActionType,
          InitiatingProcessFileName
| order by Timestamp desc
```

This query looks for network events involving destination port 53. It does not independently provide every DNS query name.

Where populated, use DNS-specific telemetry or DNS server logs to investigate the queried domain.

## Stage D — Advanced analysis

A suspicious DNS investigation may involve several indicators:

| Indicator | Why it matters |
|---|---|
| Repeated unusual queries | May indicate automated communication |
| Unexpected domains | May indicate an unfamiliar external dependency |
| Unusual query volume | May indicate abnormal application behaviour |
| Unusual subdomain patterns | May warrant investigation for encoded or automated traffic |
| DNS followed by unusual outbound connections | May indicate coordinated network activity |

These indicators require context. Content delivery networks, software updates and security products can also generate frequent or unfamiliar DNS requests.

### Final task

Create a DNS investigation report with:

- Source device.
- Queried domain.
- DNS response.
- Timestamp.
- Associated process, if available.
- Subsequent network activity.
- Reputation and organisational context.
- Final assessment.

**Expected outcome:** You should understand how DNS evidence contributes to an investigation into suspicious external communication.

---

# 7. SCENARIO FIVE — NETWORK TUNNELLING INVESTIGATION

## Incident briefing

A security alert identifies an unexpected long-lived network connection from a workstation.

The SOC analyst must determine whether the connection is legitimate administration, an approved VPN or potentially unauthorised tunnelling.

### Attacker perspective

Tunnelling can encapsulate one form of network traffic inside another.

At a high level, an attacker may seek to use an existing communication channel to make traffic between systems possible across network boundaries.

Examples of technologies and protocols that may be involved include:

- SSH.
- VPN protocols.
- HTTP and HTTPS proxies.
- DNS-based communication.
- Encrypted network sessions.

**Critical distinction:** SSH, VPN and encrypted traffic are legitimate technologies. Their presence alone does not establish malicious activity.

## Stage A — Identify network connections

On Windows:

```powershell
Get-NetTCPConnection |
Select-Object LocalAddress, LocalPort,
              RemoteAddress, RemotePort, State
```

Identify associated processes:

```powershell
Get-NetTCPConnection -State Established |
ForEach-Object {
    $connection = $_
    $process = Get-Process -Id $connection.OwningProcess -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        LocalAddress  = $connection.LocalAddress
        LocalPort     = $connection.LocalPort
        RemoteAddress = $connection.RemoteAddress
        RemotePort    = $connection.RemotePort
        Process       = $process.ProcessName
        PID           = $connection.OwningProcess
    }
}
```

On Kali:

```bash
ss -tulpen
ss -tpn
```

These commands show local listening sockets and network connections.

## Stage B — Inspect network traffic

Capture SSH-related traffic in the authorised lab:

```bash
sudo tcpdump -i <INTERFACE> -nn 'tcp port 22'
```

This helps establish whether traffic involving TCP port 22 is present.

It does not reveal the contents of encrypted sessions.

## Stage C — Investigate the endpoint

In Defender XDR:

```kusto
DeviceNetworkEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, LocalIP,
          LocalPort, RemoteIP, RemotePort,
          Protocol, InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by Timestamp desc
```

Correlate this with process telemetry:

```kusto
DeviceProcessEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, FileName,
          ProcessCommandLine, AccountName,
          InitiatingProcessFileName
| order by Timestamp desc
```

## Stage D — Determine whether tunnelling is plausible

Investigate these questions:

1. Is the connection approved?
2. Is the destination known?
3. Which process owns the connection?
4. Which account initiated the process?
5. How long has the connection existed?
6. Is the connection expected for that endpoint?
7. Is there a legitimate business reason?
8. Do firewall, proxy or VPN logs support the activity?

### Advanced indicators

- A long-lived connection to an unfamiliar destination.
- An unexpected process maintaining external communication.
- An endpoint communicating outside its normal network profile.
- Network activity that does not match the device's business purpose.
- Connections associated with unexpected user accounts.

No single indicator proves tunnelling.

### Final task

Prepare a tunnelling investigation assessment that distinguishes:

- Confirmed approved connection.
- Unusual connection requiring further investigation.
- Suspected unauthorised tunnel.
- Insufficient evidence.

Explain what evidence supports your conclusion.

---

# 8. SCENARIO SIX — LATERAL MOVEMENT INVESTIGATION

## Incident briefing

A workstation has generated suspicious authentication events involving another internal device.

The SOC analyst needs to determine whether the activity is consistent with normal administration or potential lateral movement.

### Attacker perspective

Lateral movement describes attempts to move from one system to another within an environment.

An attacker who has access to one endpoint may seek to reach additional systems.

The objective could be to:

- Access more valuable systems.
- Reach sensitive resources.
- Expand access.
- Identify systems with higher privileges.

## Stage A — Establish the network context

On Windows:

```powershell
hostname
whoami
ipconfig /all
Get-NetTCPConnection
```

On Kali:

```bash
ip -br addr
ip route
```

## Stage B — Review authentication evidence

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625,4648,4672
    StartTime = (Get-Date).AddHours(-24)
} | Select-Object TimeCreated, Id, Message
```

### Logon types to understand

| Logon type | General meaning |
|---|---|
| 2 | Interactive logon |
| 3 | Network logon |
| 4 | Batch logon |
| 5 | Service logon |
| 7 | Workstation unlock |
| 10 | Remote interactive logon |

Logon types must be interpreted in context. For example, network logons can be generated by ordinary file sharing and application activity.

## Stage C — Build a multi-device timeline

For each relevant event, record:

- Source device.
- Destination device.
- Account.
- Timestamp.
- Logon type.
- Authentication result.
- Associated process.
- Whether the connection was expected.

## Stage D — Defender XDR correlation

```kusto
DeviceLogonEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
          ActionType, RemoteIP, LogonType
| order by Timestamp desc
```

Use the results to identify devices and accounts involved in the activity.

### Final task

Create a simple relationship map showing the source device, destination device and account involved.

Do not conclude that lateral movement occurred solely because one device authenticated to another. Validate the activity against normal administration, service accounts and business operations.

---

# 9. SCENARIO SEVEN — DATA COLLECTION AND EXFILTRATION INDICATORS

## Incident briefing

A workstation has generated unusual outbound network activity. The organisation is concerned that sensitive information may have been collected or transferred.

### Attacker perspective

Data theft may involve:

1. Identifying useful information.
2. Accessing relevant files.
3. Collecting information.
4. Preparing it for transfer.
5. Communicating with an external destination.

Modern extortion incidents may involve data theft and disclosure threats, even where encryption is not observed.

## Stage A — Create synthetic investigation data

On Windows:

```powershell
New-Item -Path "$env:TEMP\SOC-Lab-Data" -ItemType Directory -Force

Set-Content `
-Path "$env:TEMP\SOC-Lab-Data\sample-records.txt" `
-Value "Synthetic SOC training data. No real personal information."
```

Inspect the file:

```powershell
Get-Item "$env:TEMP\SOC-Lab-Data\sample-records.txt"
```

Calculate its hash:

```powershell
Get-FileHash "$env:TEMP\SOC-Lab-Data\sample-records.txt" -Algorithm SHA256
```

### Why hashing matters

A cryptographic hash creates a fingerprint of the file.

You can use it to:

- Identify a specific file.
- Compare copies.
- Check whether a file changed.
- Document evidence consistently.

A hash does not prove that a file is malicious.

## Stage B — Inspect file activity

```powershell
Get-ChildItem "$env:TEMP\SOC-Lab-Data" -Force |
Select-Object Name, Length, CreationTime, LastWriteTime
```

Review relevant endpoint telemetry where available.

## Stage C — Investigate network activity

```kusto
DeviceNetworkEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, RemoteIP,
          RemotePort, Protocol,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by Timestamp desc
```

### What to investigate

- Was there unusual outbound communication?
- Which process initiated it?
- Was there a large or unusual volume of traffic?
- Was the destination expected?
- Was the activity associated with a user session?
- Was there preceding file or archive activity?

### Important limitation

Network volume alone does not prove data exfiltration. Software updates, backups, cloud synchronisation and ordinary business applications can generate substantial traffic.

### Final task

Produce an evidence-based assessment of whether the available evidence supports:

- Normal file activity.
- Suspicious collection behaviour.
- Unusual outbound communication.
- Suspected data exfiltration.
- Confirmed data exfiltration, if supported by sufficient evidence.

Never label an incident as confirmed exfiltration without evidence that information actually left the environment.

---

# 10. SCENARIO EIGHT — PRIVILEGE AND ACCOUNT CHANGE INVESTIGATION

## Incident briefing

An alert reports a new account or unexpected change to a privileged group.

### Attacker perspective

The objective may be to obtain additional permissions or create access that is not authorised by the organisation.

### Stage A — Establish account and group membership

```powershell
Get-LocalUser
```

```powershell
Get-LocalGroup
```

```powershell
Get-LocalGroupMember Administrators
```

```powershell
whoami /groups
```

### Stage B — Review relevant event IDs

| Event ID | Meaning |
|---|---|
| 4720 | User account created |
| 4722 | User account enabled |
| 4725 | User account disabled |
| 4726 | User account deleted |
| 4728 | Member added to global security group |
| 4732 | Member added to local security group |
| 4756 | Member added to universal security group |
| 4672 | Special privileges assigned to a new logon |

Retrieve relevant events:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4720,4722,4725,4726,4728,4732,4756,4672
    StartTime = (Get-Date).AddDays(-1)
} | Select-Object TimeCreated, Id, Message
```

### Stage C — Investigative questions

- Who initiated the change?
- Which account was affected?
- Which group was modified?
- Was the change approved?
- Was the account already privileged?
- Did the change occur outside normal working hours?
- Was there subsequent suspicious activity?

### Final task

Write an account-change incident report identifying the actor, affected account, group, timestamp, authorisation status and business impact.

---

# 11. ADVANCED DEFENDER XDR — INVESTIGATION AND CORRELATION

Microsoft Defender XDR is more than an alert dashboard. It allows analysts to investigate endpoint, identity and network evidence together.

The Advanced Hunting workspace uses Kusto Query Language (KQL).

## 11.1 Understand the main tables

| Table | Primary use |
|---|---|
| DeviceProcessEvents | Process execution |
| DeviceNetworkEvents | Network activity |
| DeviceLogonEvents | Logon activity |
| DeviceFileEvents | File activity |
| DeviceRegistryEvents | Registry activity |
| AlertInfo | Alert information |
| AlertEvidence | Evidence associated with alerts |

Telemetry availability depends on licensing, configuration, device onboarding and retention.

## 11.2 Find recent process activity

```kusto
DeviceProcessEvents
| where Timestamp > ago(24h)
| summarize EventCount = count()
    by DeviceName, FileName
| order by EventCount desc
```

**Purpose:** Identify frequently observed process activity and establish a baseline.

## 11.3 Identify network activity by process

```kusto
DeviceNetworkEvents
| where Timestamp > ago(24h)
| summarize ConnectionCount = count()
    by DeviceName, InitiatingProcessFileName, RemoteIP
| order by ConnectionCount desc
```

**Purpose:** Understand which processes communicate with which remote IP addresses.

## 11.4 Investigate a specific endpoint

```kusto
DeviceNetworkEvents
| where DeviceName == "<DEVICE-NAME>"
| where Timestamp > ago(24h)
| project Timestamp, RemoteIP, RemotePort,
          Protocol, ActionType,
          InitiatingProcessFileName
| order by Timestamp desc
```

## 11.5 Correlate process and network activity

Start by identifying a suspicious process in `DeviceProcessEvents`.

Then use the endpoint name, process name and time window to investigate related network events in `DeviceNetworkEvents`.

Do not assume that two events are related just because they occurred close together. Confirm the device, process identity and available process identifiers.

## 11.6 Understand KQL operators

| Operator | Purpose |
|---|---|
| `where` | Filters records |
| `project` | Selects columns |
| `summarize` | Aggregates data |
| `count()` | Counts records |
| `by` | Groups results |
| `order by` | Sorts results |
| `distinct` | Returns unique values |
| `ago()` | Defines a time relative to now |
| `join` | Combines datasets |

A good analyst does not just copy KQL. They understand what the query filters out and what evidence remains.

---

# 12. DETECTION ENGINEERING — FROM OBSERVATION TO DETECTION

An investigation becomes more valuable when you can explain how similar activity could be detected in the future.

## 12.1 Detection logic

A useful detection should define:

- **Data source:** Where the evidence comes from.
- **Condition:** What behaviour is unusual.
- **Threshold:** How much activity is considered abnormal, if applicable.
- **Context:** Which devices, users and applications are involved.
- **Exclusions:** What legitimate activity might trigger the detection.
- **Response:** What the analyst should do when it fires.

## 12.2 Example detection concept

**Detection name:** Unusual outbound connection from an endpoint.

**Data source:** DeviceNetworkEvents.

**Behaviour of interest:** A process communicating with a destination that is not normally associated with the endpoint.

**Investigative context:**

- Is the process expected?
- Is the destination approved?
- Is the endpoint managed?
- Is the user expected to initiate this activity?

**Potential false positives:**

- Software updates.
- Cloud applications.
- VPN software.
- Security agents.
- Business-critical integrations.

Do not create a detection based solely on a destination port. Ports are not reliable indicators of malicious intent by themselves.

---

# 13. INCIDENT RESPONSE — WHAT HAPPENS AFTER DETECTION?

Detection is only one part of SOC operations.

A professional response follows a controlled process.

## 13.1 Triage

- Review the alert.
- Identify the affected endpoint and account.
- Establish severity.
- Confirm whether the activity is expected.
- Identify related alerts.

## 13.2 Investigation

- Collect endpoint evidence.
- Review authentication events.
- Examine network activity.
- Establish a timeline.
- Identify affected systems.
- Assess the potential impact.

## 13.3 Containment

Containment actions must follow organisational authority and procedures.

Examples include:

- Isolating an affected endpoint using approved security tooling.
- Disabling or restricting an affected account.
- Blocking a confirmed malicious destination.
- Escalating to the incident response team.

Do not independently disconnect or alter production systems outside your authority.

## 13.4 Eradication and recovery

The responsible team should:

- Remove the confirmed cause.
- Address the security weakness.
- Restore affected services.
- Validate endpoint health.
- Monitor for recurrence.

## 13.5 Lessons learned

Ask:

- Why did the incident occur?
- Which control failed or was missing?
- Could the activity have been detected earlier?
- Were the logs sufficient?
- Should the detection rule be improved?
- What should be changed in the response procedure?

---

# 14. PROFESSIONAL SOC INVESTIGATION REPORT TEMPLATE

Use this structure for every practical scenario.

## Incident identification

- Incident reference:
- Date and time:
- Analyst:
- Severity:
- Affected device:
- Affected account:

## Executive summary

Explain the incident in three to five sentences.

## Initial alert

- What triggered the investigation?
- Which security tool generated the alert?
- What was the initial concern?

## Investigation

- Commands executed:
- Tools used:
- Logs reviewed:
- Network evidence:
- Endpoint evidence:
- Identity evidence:

## Timeline

| Timestamp | Device | Event | Evidence |
|---|---|---|---|
| [Time] | [Device] | [Activity] | [Log or observation] |
| [Time] | [Device] | [Activity] | [Log or observation] |

## Findings

Separate confirmed observations from interpretations.

**Confirmed facts:** What the logs or evidence directly show.

**Assessment:** What you believe the activity means.

**Unknowns:** What you cannot yet establish.

## Impact

- Affected users:
- Affected systems:
- Potential data exposure:
- Service impact:

## Recommended response

List proportionate actions within your authority and identify any escalation required.

## Final classification

Choose one:

- Benign activity.
- Suspicious activity.
- Confirmed security incident.
- Inconclusive — further investigation required.

## Confidence

- High: Multiple consistent sources support the conclusion.
- Medium: Evidence supports the conclusion but important gaps remain.
- Low: Evidence is limited or ambiguous.

---

# 15. ADVANCED ANALYST KNOWLEDGE CHECKLIST

Use this to assess your progress.

## Network analysis

- [ ] Explain TCP and UDP.
- [ ] Explain DNS resolution.
- [ ] Understand private and public IP addressing.
- [ ] Explain common network ports and services.
- [ ] Interpret a TCP connection.
- [ ] Read basic Wireshark captures.
- [ ] Explain the purpose and risks of network tunnelling.

## Windows investigation

- [ ] Use PowerShell to inspect processes.
- [ ] Identify process parent-child relationships.
- [ ] Review Windows Security events.
- [ ] Explain important logon event IDs.
- [ ] Identify local users and group membership.
- [ ] Understand Sysmon telemetry.

## Defender XDR

- [ ] Navigate incident and alert information.
- [ ] Use Advanced Hunting.
- [ ] Query DeviceProcessEvents.
- [ ] Query DeviceNetworkEvents.
- [ ] Query DeviceLogonEvents.
- [ ] Correlate evidence across tables.
- [ ] Explain false positives.

## SOC operations

- [ ] Triage an alert.
- [ ] Establish an investigation timeline.
- [ ] Assess severity and impact.
- [ ] Preserve relevant evidence.
- [ ] Document findings.
- [ ] Escalate appropriately.
- [ ] Recommend detection improvements.

---

# 16. FINAL PRACTICAL ASSESSMENT — MULTI-STAGE INCIDENT

## Scenario

A fictional organisation reports unusual activity on a Windows workstation.

The investigation team has the following concerns:

1. Unusual network discovery activity.
2. Several authentication failures.
3. A successful account login.
4. Unexpected process execution.
5. An unfamiliar external network connection.
6. Possible data collection.

Your task is to investigate the evidence in sequence.

### Investigation sequence

**Task 1 — Establish the baseline**

Collect the Kali and Windows network configuration and identify the endpoint.

**Task 2 — Investigate network discovery**

Review authorised lab scan activity and determine which services were observed.

**Task 3 — Investigate authentication**

Review Security events and establish whether failures were followed by a successful login.

**Task 4 — Investigate process execution**

Identify relevant processes, parent processes, accounts and timestamps.

**Task 5 — Investigate external communication**

Review network connections and identify the initiating process.

**Task 6 — Investigate file activity**

Review the synthetic training files and document their hashes.

**Task 7 — Correlate the evidence**

Build one timeline using the available Windows, network and Defender XDR evidence.

**Task 8 — Write the final report**

Explain what is confirmed, what is suspected and what remains unknown.

### Assessment criteria

| Skill | What demonstrates competence |
|---|---|
| Technical execution | Commands are appropriate and correctly used |
| Investigation | Evidence is collected in a logical sequence |
| Correlation | Events are connected using reliable identifiers |
| Critical thinking | Alternative explanations are considered |
| Accuracy | Facts are separated from assumptions |
| Reporting | Findings are clear and reproducible |
| Response | Recommendations are proportionate |

**The standard you should aim for:** Do not just say, "This looks malicious." Explain which evidence supports that assessment, what alternative explanations exist, and what additional evidence would change your conclusion.

---

# 17. IMPORTANT PROFESSIONAL DISTINCTION

A junior SOC analyst is generally expected to become competent in:

- Alert triage.
- Basic endpoint investigation.
- Identity and authentication analysis.
- Network fundamentals.
- SIEM and XDR queries.
- Incident documentation.
- Escalation and communication.

More advanced responsibilities can include:

- Threat hunting.
- Detection engineering.
- Malware analysis.
- Advanced DFIR.
- Enterprise identity investigations.
- Complex network investigations.

You do not need to master every specialist discipline before applying for a Tier 1 SOC position. You do need to demonstrate sound investigative thinking and the ability to explain your evidence.

**End of Advanced SOC Operations Playbook — Version 2.0**
