ADVANCED SOC
TOOL OPERATIONS PLAYBOOK
Scenario-Based Training • Attack and Defence Perspectives • Practical Investigation

Document details	Description
Version	1.0
Level	Advanced beginner to junior SOC analyst
Environment	Kali Linux Purple • Windows 10 • VirtualBox • Microsoft Defender XDR
Core tools	Nmap • Wireshark • Sysmon • PowerShell • Microsoft Defender XDR
Purpose	Build practical skills in network discovery, packet analysis, endpoint telemetry, evidence collection, detection and incident investigation.

Authorised-use boundary: Perform active testing only against systems you own or have explicit permission to assess. Keep exercises inside an isolated VirtualBox host-only or internal network. Use synthetic data and test accounts. Do not scan public systems, automate password attempts, or make changes to production endpoints.

 
Contents
•	1. How the five tools fit together
•	2. Lab architecture and preparation
•	3. Tool One — Nmap
•	4. Tool Two — Wireshark
•	5. Tool Three — Sysmon
•	6. Tool Four — PowerShell
•	7. Tool Five — Microsoft Defender XDR
•	8. Integrated multi-stage SOC investigation
•	9. Four-week practical training programme
•	10. Interview knowledge and analyst standards
•	11. Investigation report template
•	12. Troubleshooting and technical cautions
 
1. How the five tools fit together
A SOC analyst uses different tools to answer different investigative questions. Nmap helps describe exposed services; Wireshark inspects network packets; Sysmon provides detailed Windows telemetry; PowerShell supports endpoint investigation and evidence collection; Defender XDR correlates security telemetry and supports response.
Tool	Primary role	Typical question
Nmap	Network discovery and service identification	Which hosts and services are reachable in the authorised lab?
Wireshark	Packet capture and protocol analysis	What communication actually occurred on the network?
Sysmon	Windows endpoint telemetry	Which process, file, registry or network events occurred?
PowerShell	Windows investigation and automation	What is the endpoint doing, and what evidence can be collected?
Microsoft Defender XDR	Detection, correlation and response	Do multiple signals form a security incident, and what action is appropriate?

1.1 Example investigation workflow
1.	An alert or operational concern identifies unusual network activity.
2.	Nmap is used in the isolated lab to understand the authorised target's exposed services.
3.	Wireshark captures and inspects DNS, TCP and other relevant traffic.
4.	Sysmon provides endpoint process and network events that may explain the traffic.
5.	PowerShell collects Windows configuration, process, connection and event-log evidence.
6.	Defender XDR is used to correlate available telemetry, assess the alert and document the outcome.
Important: This is an example workflow, not a mandatory sequence. In a real SOC, an XDR alert often starts the investigation, and the analyst chooses the next tool based on the evidence gap.

2. Lab architecture and preparation
2.1 Suggested lab layout
Component	Role	Configuration notes
Kali Linux Purple	Analyst workstation and network testing VM	Use a host-only or internal VirtualBox network for active lab exercises.
Windows 10	Endpoint under investigation	Record hostname, IP, logged-in test account and network settings.
Microsoft Defender XDR	Central endpoint detection and investigation	Device must be correctly onboarded and licensed telemetry available.
Wireshark	Packet capture and analysis	Capture only on the lab interface and retain the PCAP as evidence.
Sysmon	Detailed endpoint event collection	Use an appropriate configuration; event coverage depends on configuration.

2.2 Establish a baseline
Before investigating unusual behaviour, record what normal looks like. A baseline reduces false positives and helps an analyst distinguish expected administration from activity that needs investigation.
BASH AND POWERSHELL
# Kali — network configuration
ip -br addr
ip route
cat /etc/resolv.conf
ss -tulpen

# Windows PowerShell — endpoint identity and network
hostname
whoami
Get-Date
ipconfig /all
Get-NetIPConfiguration
Get-NetTCPConnection
•	Record hostname, IP address, DNS resolver, default gateway, logged-in user and active interfaces.
•	Record listening services and established connections.
•	Record the date, time zone and time source where relevant.
•	Use a consistent lab time window when comparing events across tools.
Evidence quality: Timestamps from different systems may be affected by time-zone settings, clock drift and ingestion delay. Normalise timestamps before building a timeline.

3. Tool One — Nmap
Nmap (Network Mapper) is used for network discovery and security auditing. It can identify reachable hosts, exposed ports and, where possible, service information.
3.1 Core concepts
Term	Meaning	Investigation relevance
Host discovery	Determining which devices appear reachable	Helps identify the systems involved in lab activity.
Port scanning	Checking TCP or UDP ports	Shows which services may be exposed.
Service detection	Attempting to identify services on ports	Adds context to an open port.
Open	A service is accepting connections	Investigate whether the service is expected and appropriately restricted.
Closed	The host responds but no service is listening	Shows the host is reachable but the port is not accepting connections.
Filtered	Filtering prevents a clear result	May reflect firewall or network controls.

3.2 Install and verify
KALI LINUX
sudo apt update
sudo apt install nmap -y
nmap --version
ip -br addr
ip route
3.3 Scenario A — Investigate authorised network discovery
Incident briefing: A Windows lab workstation has generated unusual network activity. The analyst needs to establish whether a known, authorised lab scan occurred and which services were observed.
Step 1 — Identify the target. On Windows, record its IP address:
WINDOWS POWERSHELL
ipconfig
hostname
Step 2 — From Kali, perform a limited TCP connect scan and service identification against the Windows lab IP only:
KALI LINUX
nmap -sT -sV WINDOWS-LAB-IP
nmap -sT -sV WINDOWS-LAB-IP -oN nmap-report.txt
Option	Meaning
-sT	TCP connect scan.
-sV	Attempts to identify service versions.
-oN	Saves results in normal text format.

Step 3 — Interpret the result. The following is hypothetical output, not a prediction of what your VM will expose:
EXAMPLE OUTPUT
PORT     STATE SERVICE
135/tcp  open  msrpc
445/tcp  open  microsoft-ds
3389/tcp open  ms-wbt-server
Ask whether each service is expected, required and appropriately restricted. Do not assume that an open port is vulnerable or that a scan means the host was compromised.
Step 4 — Review Windows connection and listening-state evidence:
WINDOWS POWERSHELL
Get-NetTCPConnection |
    Select-Object LocalAddress, LocalPort,
        RemoteAddress, RemotePort, State

Get-NetTCPConnection -State Listen
Step 5 — If the endpoint is onboarded and the telemetry is available, search Defender XDR:
DEFENDER XDR — ADVANCED HUNTING
DeviceNetworkEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, LocalIP, LocalPort,
    RemoteIP, RemotePort, ActionType,
    InitiatingProcessFileName
| order by Timestamp desc
To narrow the results, replace the placeholder with the Kali lab IP:
KQL
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIP == "KALI-LAB-IP"
| project Timestamp, DeviceName, RemoteIP, RemotePort,
    ActionType, InitiatingProcessFileName
| order by Timestamp desc
Telemetry limitation: Defender network events do not necessarily represent every inbound connection, rejected probe or firewall event. Validate with Windows Defender Firewall logs, packet capture or other network telemetry where available.

3.4 Analyst assessment
•	Was the source device identified?
•	Was the target the expected Windows lab endpoint?
•	Which ports were observed and what services were identified?
•	Does the activity match the authorised exercise time?
•	Is there evidence of a successful connection or only a probe?
•	Was there any related authentication, process or file activity?
3.5 Nmap competency checklist
•	☐ Understand TCP and UDP.
•	☐ Interpret open, closed and filtered states.
•	☐ Identify services from scan output.
•	☐ Save reproducible scan reports.
•	☐ Explain why scanning alone does not establish compromise.
4. Tool Two — Wireshark
Wireshark captures and analyses network packets. It helps an analyst inspect actual communication, including source and destination addresses, ports, protocols, TCP flags, DNS requests and visible protocol metadata. Encrypted application payloads generally cannot be read without appropriate decryption material and authorisation.
4.1 Install and prepare
KALI LINUX
sudo apt update
sudo apt install wireshark -y
wireshark --version
ip -br addr
Start Wireshark, select the interface connected to the isolated lab network and begin a capture. Avoid capturing unrelated networks or other people's traffic.
4.2 Scenario A — Investigate DNS activity
Incident briefing: A Windows endpoint has requested an unfamiliar domain. The analyst needs to inspect the DNS query and response, then correlate the result with endpoint telemetry.
Step 1 — Start a capture and use this display filter:
WIRESHARK DISPLAY FILTER
dns
Step 2 — Generate an ordinary, benign DNS lookup from the Windows lab VM:
WINDOWS POWERSHELL OR COMMAND PROMPT
nslookup example.com
Step 3 — Apply useful display filters:
Display filter	Purpose
dns	All DNS packets.
dns.flags.response == 0	DNS requests.
dns.flags.response == 1	DNS responses.
dns.qry.type == 1	A-record queries.
tcp	TCP packets.
udp	UDP packets.
icmp	ICMP packets.
ip.addr == 192.168.1.10	Packets involving the specified IP; replace with your lab IP.
tcp.port == 443	TCP packets involving port 443.

Step 4 — Select a DNS request and inspect Ethernet, IP, UDP and DNS fields. Record the query name, query type, response code, returned address and timestamp.
Step 5 — Save the capture as dns-investigation.pcapng. Record the capture interface, start/end time and the activity used to generate the traffic.
4.3 Scenario B — Investigate TCP communication
Incident briefing: An endpoint is communicating with an unfamiliar destination. The analyst needs to understand the connection pattern, not infer intent from a port number alone.
WIRESHARK DISPLAY FILTERS
ip.addr == WINDOWS-LAB-IP
tcp.flags.syn == 1
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.reset == 1
A typical TCP connection establishment uses SYN, SYN-ACK and ACK. Retransmissions, resets or unanswered requests may help explain connectivity behaviour, but do not independently prove malicious activity.
Step 1 — Identify the source and destination addresses.
Step 2 — Record the source and destination ports and protocol.
Step 3 — Inspect TCP handshake behaviour, retransmissions and resets.
Step 4 — Compare the packet timestamps with Sysmon and Defender XDR events.
Step 5 — Explain what the capture can and cannot establish. TLS encryption may hide application content even when connection metadata is visible.
4.4 Wireshark competency checklist
•	☐ Identify source and destination IP addresses.
•	☐ Apply display filters.
•	☐ Analyse DNS queries and responses.
•	☐ Understand TCP handshakes, resets and retransmissions.
•	☐ Save PCAP evidence with capture context.
•	☐ Explain encryption and visibility limitations.
•	☐ Correlate packet evidence with endpoint events.
5. Tool Three — Sysmon
Sysmon (System Monitor), part of Microsoft Sysinternals, records detailed Windows activity in the Windows Event Log. It can provide process, network, file, registry and DNS telemetry, depending on its configuration.
5.1 Important Sysmon event IDs
Event ID	Event	SOC use
1	Process creation	Investigate executable, command line, user and parent process.
3	Network connection	Associate endpoint processes with network activity.
7	Image loaded	Investigate loaded modules; can be high-volume.
8	CreateRemoteThread	Investigate cross-process thread creation.
10	Process access	Investigate one process accessing another.
11	File created	Review file creation activity.
12	Registry object create/delete	Review registry key creation or deletion.
13	Registry value set	Review registry value changes.
22	DNS query	Review DNS queries attributed to processes.

Configuration matters: Sysmon event coverage depends on the installed version and configuration. Some events may be disabled, filtered or excluded. Absence of an event is not proof that the activity did not occur.

5.2 Install and verify
Download Sysmon from Microsoft's official documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon. Extract the package, then open an elevated PowerShell window in the extracted directory.
ADMINISTRATOR POWERSHELL
.\Sysmon64.exe -accepteula -i
Get-Service Sysmon64
Get-WinEvent -ListLog *Sysmon*
5.3 Scenario A — Investigate process creation
Incident briefing: An alert reports an unusual process on a workstation. The analyst needs to identify the process, its parent, the account and related activity.
Step 1 — Generate harmless lab activity:
WINDOWS POWERSHELL
New-Item -Path "$env:TEMP\SOC-Lab" -ItemType Directory -Force
Set-Content "$env:TEMP\SOC-Lab\test.txt" "Synthetic SOC training evidence"
Start-Process notepad.exe
Step 2 — Retrieve Sysmon process creation events:
WINDOWS POWERSHELL
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddHours(-1)
} | Select-Object TimeCreated, Message
Step 3 — Examine the event's image path, command line, process ID, parent process ID, parent image and user. For the benign exercise, PowerShell launching Notepad is expected. In an actual investigation, assess whether the parent-child relationship is normal for that device and user.
5.4 Scenario B — Review network and file events
WINDOWS POWERSHELL
# Network connection events
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 3
    StartTime = (Get-Date).AddHours(-1)
} | Select-Object TimeCreated, Message

# File creation events
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 11
    StartTime = (Get-Date).AddHours(-1)
} | Select-Object TimeCreated, Message

# DNS query events
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 22
    StartTime = (Get-Date).AddHours(-2)
} | Select-Object TimeCreated, Message
Compare the events with the lab actions and Wireshark capture. Check whether the process, destination, query and timestamp align.
5.5 Sysmon competency checklist
•	☐ Install and verify Sysmon.
•	☐ Locate the Sysmon Operational log.
•	☐ Interpret Event ID 1.
•	☐ Interpret Event ID 3.
•	☐ Interpret Event ID 11.
•	☐ Interpret Event ID 22.
•	☐ Understand parent-child process relationships.
•	☐ Explain configuration filters and telemetry gaps.
6. Tool Four — PowerShell
PowerShell is a command shell and scripting language used for Windows administration, investigation and automation. It is also a platform that can be misused, so an analyst should assess the context of its execution rather than treating PowerShell itself as malicious.
6.1 Essential investigation commands
Command	Purpose
Get-Process	List running processes.
Get-Service	Inspect Windows services.
Get-NetTCPConnection	Inspect TCP connections and listening ports.
Get-NetIPConfiguration	Inspect network configuration.
Get-LocalUser	List local accounts.
Get-LocalGroupMember	Inspect local group membership.
Get-WinEvent	Retrieve Windows event records.
Get-FileHash	Calculate a cryptographic file hash.
Get-ChildItem	List files and directories.
Get-CimInstance	Query Windows management information.

6.2 Scenario A — Investigate an endpoint
Incident briefing: A workstation has generated an alert about an unexpected network connection. The analyst needs a point-in-time view of the endpoint.
Step 1 — Identify the system and user:
WINDOWS POWERSHELL
hostname
whoami
Get-Date
Step 2 — Review network configuration:
WINDOWS POWERSHELL
Get-NetIPConfiguration
Get-DnsClientServerAddress
Step 3 — Review established connections:
WINDOWS POWERSHELL
Get-NetTCPConnection -State Established
Step 4 — Associate connections with owning processes:
WINDOWS POWERSHELL
Get-NetTCPConnection -State Established |
ForEach-Object {
    $connection = $_
    $process = Get-Process -Id $connection.OwningProcess `
        -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        RemoteIP   = $connection.RemoteAddress
        RemotePort = $connection.RemotePort
        LocalPort  = $connection.LocalPort
        Process    = $process.ProcessName
        PID        = $connection.OwningProcess
    }
}
Step 5 — Review process ancestry and command lines:
WINDOWS POWERSHELL
Get-CimInstance Win32_Process |
Select-Object Name, ProcessId, ParentProcessId,
    ExecutablePath, CommandLine
Step 6 — Review running services and local accounts:
WINDOWS POWERSHELL
Get-Service | Where-Object Status -eq 'Running'

Get-LocalUser |
Select-Object Name, Enabled, LastLogon
Step 7 — Review recent successful and failed logons:
WINDOWS POWERSHELL
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
    StartTime = (Get-Date).AddHours(-24)
} | Select-Object TimeCreated, Id, Message
6.3 Scenario B — Collect synthetic file evidence
Incident briefing: The SOC needs to document a harmless training file and export relevant Sysmon events. Do not use real sensitive records for this exercise.
WINDOWS POWERSHELL
# Identify the training file
Get-Item "$env:TEMP\SOC-Lab\test.txt"

# Calculate SHA-256
Get-FileHash "$env:TEMP\SOC-Lab\test.txt" -Algorithm SHA256

# Record basic file metadata
Get-Item "$env:TEMP\SOC-Lab\test.txt" |
    Select-Object Name, Length, CreationTime, LastWriteTime

# Export selected Sysmon events
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1,3,11
    StartTime = (Get-Date).AddHours(-2)
} | Export-Csv "$env:TEMP\SOC-Lab\sysmon-evidence.csv" `
    -NoTypeInformation

# Hash the export
Get-FileHash "$env:TEMP\SOC-Lab\sysmon-evidence.csv" -Algorithm SHA256
Evidence handling: A hash helps identify a file and detect changes; it does not prove that the file is malicious or that the collection process was forensically sound. Preserve originals, document collection time and source, and follow the organisation's evidence-handling procedure.

6.4 Scenario C — Investigate PowerShell logging
An alert reports unexpected PowerShell activity. Review the PowerShell Operational log:
WINDOWS POWERSHELL
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-PowerShell/Operational'
    StartTime = (Get-Date).AddHours(-4)
} | Select-Object TimeCreated, Id, Message
Event ID 4103 is associated with module logging; Event ID 4104 is associated with script block logging. The relevant logging policies must be enabled for these events to be available. Investigate the account, script content where available, parent process, timestamp, path and related network events.
6.5 PowerShell competency checklist
•	☐ Inspect processes and services.
•	☐ Inspect TCP connections and network configuration.
•	☐ Review local users and groups.
•	☐ Retrieve Security and PowerShell event logs.
•	☐ Calculate file hashes.
•	☐ Export relevant evidence.
•	☐ Distinguish evidence collection from remediation.
7. Tool Five — Microsoft Defender XDR
Microsoft Defender XDR is a security operations platform that brings together signals from supported Microsoft security products. It helps analysts investigate alerts and incidents, correlate endpoint and identity activity, and perform approved response actions.
7.1 Understand the product ecosystem
Capability	Primary focus
Microsoft Defender for Endpoint	Endpoint detection, investigation and response.
Microsoft Defender for Identity	Identity-related threat detection.
Microsoft Defender for Office 365	Email and collaboration security.
Microsoft Defender for Cloud Apps	Cloud application visibility and control.
Microsoft Entra ID	Identity, authentication and access management.

Available data depends on licensing, configuration, onboarding, permissions and retention. Do not assume every table or field will be populated in every tenant.
7.2 Core investigation areas
•	Incidents and alerts.
•	Device inventory.
•	Device timeline.
•	Advanced Hunting.
•	Evidence and entities.
•	Response actions and action history.
•	Incident reporting and escalation.
7.3 Common Advanced Hunting tables
Table	Typical use
DeviceProcessEvents	Process execution and process context.
DeviceNetworkEvents	Endpoint network activity.
DeviceLogonEvents	Endpoint logon activity.
DeviceFileEvents	File activity.
DeviceRegistryEvents	Registry changes.
DeviceEvents	Other endpoint events.
AlertInfo	Alert metadata.
AlertEvidence	Entities and evidence associated with alerts.

7.4 Scenario A — Investigate suspicious process execution
Incident briefing: An alert concerns an unusual process on a Windows endpoint. The analyst needs to establish the process context.
KQL
DeviceProcessEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
    FileName, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
To investigate one endpoint, replace the placeholder with the exact device name:
KQL
DeviceProcessEvents
| where DeviceName == "YOUR-DEVICE-NAME"
| where Timestamp > ago(24h)
| project Timestamp, FileName, ProcessCommandLine,
    AccountName, InitiatingProcessFileName
| order by Timestamp desc
Assess executable path, command line, account, parent process, process identifiers and related file or network events. A suspicious-looking command line is a lead, not a final conclusion.
7.5 Scenario B — Investigate network communication
KQL
DeviceNetworkEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, LocalIP, RemoteIP,
    RemotePort, Protocol, InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
To narrow to a destination:
KQL
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIP == "SUSPECT-IP"
| project Timestamp, DeviceName, RemoteIP, RemotePort,
    InitiatingProcessFileName
| order by Timestamp desc
Investigate both the destination and the initiating process. Consider whether the destination is expected for the device, whether the process is trusted and whether the connection aligns with normal business activity.
7.6 Scenario C — Investigate logon activity
KQL
DeviceLogonEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
    ActionType, RemoteIP, LogonType, FailureReason
| order by Timestamp desc
Check the account, device, source IP, logon type, result and subsequent activity. Failed logons followed by a success do not automatically establish credential compromise; corroborate with user, device, MFA and identity-provider context.
7.7 Scenario D — Correlate process and network evidence
The following query is an investigative starting point. It correlates process and network records on the same device using device and process identifiers. Validate process creation times and possible PID reuse before treating a match as causal.
KQL
let Device = "YOUR-DEVICE-NAME";
let StartTime = ago(24h);
let Processes =
    DeviceProcessEvents
    | where Timestamp > StartTime
    | where DeviceName == Device
    | project ProcessTime=Timestamp, DeviceId, DeviceName,
        ProcessId, FileName, ProcessCommandLine;
let Network =
    DeviceNetworkEvents
    | where Timestamp > StartTime
    | where DeviceName == Device
    | project NetworkTime=Timestamp, DeviceId, DeviceName,
        InitiatingProcessId, RemoteIP, RemotePort,
        InitiatingProcessFileName;
Processes
| join kind=inner Network on DeviceId,
    $left.ProcessId == $right.InitiatingProcessId
| project ProcessTime, NetworkTime, DeviceName,
    FileName, ProcessCommandLine, RemoteIP, RemotePort
| order by ProcessTime desc
7.8 Alert investigation workflow
7.	Open the incident and review its severity, status and alert descriptions.
8.	Identify affected devices, accounts and other entities.
9.	Review related alerts and the device timeline.
10.	Examine process, network, file and logon activity.
11.	Build a timeline using reliable identifiers and timestamps.
12.	Assess impact, confidence and alternative explanations.
13.	Document the findings and escalate according to procedure.
14.	Take containment actions only when authorised and proportionate.
7.9 KQL operators to understand
Operator/function	Purpose
where	Filter records.
project	Select columns.
summarize	Aggregate records.
count()	Count records.
by	Group aggregation results.
order by	Sort results.
distinct	Return unique values.
ago()	Specify a time relative to now.
join	Combine datasets using matching keys.
let	Define a reusable expression or variable.

7.10 Defender XDR competency checklist
•	☐ Navigate incidents and alerts.
•	☐ Review device inventory and timelines.
•	☐ Write basic KQL filters and projections.
•	☐ Investigate process, network and logon events.
•	☐ Correlate telemetry using reliable identifiers.
•	☐ Explain false positives and data gaps.
•	☐ Document and escalate findings.
•	☐ Understand approved response actions.
8. Integrated multi-stage SOC investigation
Scenario: A fictional organisation reports unusual activity on a Windows workstation. Concerns include network discovery, unexpected process execution, unfamiliar DNS activity, an external connection and possible file activity. Your job is to establish what the evidence supports, not to force a breach narrative.
8.1 Investigation sequence
Stage	Tool	Task	Evidence to retain
1	Nmap	Perform an authorised, limited lab service check.	Scan output and target details.
2	Wireshark	Capture benign DNS and TCP activity; inspect packets.	PCAPNG and packet observations.
3	Sysmon	Generate harmless process/file activity and inspect events.	Relevant event records.
4	PowerShell	Collect system, process, connection and event evidence.	CSV exports, timestamps and hashes.
5	Defender XDR	Query available telemetry and correlate events.	KQL queries, results and alert notes.

8.2 Investigation questions
•	What activity is directly observed?
•	Which device and account are involved?
•	What is the most reliable event time?
•	Which process initiated the relevant activity?
•	Does packet evidence support the endpoint telemetry?
•	Is the activity authorised and expected?
•	What alternative explanations are plausible?
•	What additional evidence would change the assessment?
•	What is known, suspected and still unknown?
8.3 Final classification
Classification	When to use
Benign activity	Evidence supports an expected and authorised explanation.
Suspicious activity	Behaviour is unusual and needs additional investigation.
Confirmed security incident	Sufficient evidence establishes an incident under organisational criteria.
Inconclusive	Available evidence is insufficient to make a reliable determination.

Analyst standard: Do not write 'malicious' merely because an event looks unusual. State the observation, explain the interpretation, identify alternative explanations and specify what evidence is still needed.

9. Four-week practical training programme
Week	Focus	Practical work	Deliverable
1	Nmap and Wireshark	Network fundamentals, authorised service discovery, DNS capture, TCP analysis.	Network investigation report.
2	Sysmon and PowerShell	Configure telemetry, inspect process ancestry, review logs, collect and hash synthetic evidence.	Endpoint investigation report.
3	Defender XDR	Navigate incidents, write KQL, investigate process/network/logon activity, correlate events.	XDR investigation report.
4	Integrated investigation	Run a controlled multi-stage scenario, build a timeline and assess the evidence.	Complete SOC case study.

A consistent 60–90 minute session can be divided into: 10 minutes reviewing the objective, 30–45 minutes performing the lab task, 15–20 minutes interpreting evidence and 10–15 minutes writing investigation notes.
10. Interview knowledge and analyst standards
Interview question	What a strong answer demonstrates
How would you investigate a suspicious IP?	Validate the IP and context, identify the device and process, review network telemetry and check whether activity is expected.
How would you investigate unexpected PowerShell activity?	Review process ancestry, command line, user, PowerShell logs, script logging and associated network events.
How would you investigate a suspicious process?	Review path, signer/reputation where available, parent process, account, timestamps and related behaviour.
How would you investigate unusual DNS requests?	Inspect DNS query/response, source device, process attribution, domain context and subsequent connections.
How would you investigate network discovery?	Establish source, targets, ports, timing, authorisation and whether any access or follow-on activity occurred.
How would you investigate a potentially compromised endpoint?	Triage the alert, build a timeline, correlate endpoint/network/identity evidence, assess impact and escalate.
How do you distinguish malicious from legitimate activity?	Use context, multiple evidence sources, baselines, alternative explanations and a stated confidence level.

10.1 What a junior SOC analyst should be able to do
•	Explain what each tool contributes to an investigation.
•	Run basic commands and explain their purpose.
•	Read and interpret relevant output rather than copying it blindly.
•	Build a chronological timeline.
•	Separate confirmed facts from assessment and unknowns.
•	Recognise false positives and telemetry limitations.
•	Escalate clearly and avoid unauthorised remediation.
11. Professional SOC investigation report template
Incident identification: Incident reference, date/time, analyst, severity, affected device and affected account.
Executive summary: Three to five sentences describing the concern, investigation and current conclusion.
Initial alert: What triggered the investigation, which tool generated it and what was initially suspected.
Scope: Systems, accounts, data sources and time window reviewed.
Investigation steps: Commands and queries executed, tools used, logs reviewed and why each step was relevant.
Timeline: Timestamp, device, account, event, source and supporting evidence.
Confirmed facts: What the logs, packets or records directly show.
Assessment: What the observed facts may mean, with reasoning and alternative explanations.
Unknowns and limitations: Missing logs, incomplete telemetry, uncertain attribution or other gaps.
Impact: Affected users, devices, services and potential data exposure.
Recommended response: Proportionate actions and escalation required under organisational authority.
Final classification and confidence: Benign, suspicious, confirmed incident or inconclusive; high, medium or low confidence with rationale.
11.1 Timeline template
Timestamp (with timezone)	Device/account	Event	Evidence source	Analyst interpretation
[Time]	[Device / account]	[Observed activity]	[Log / packet / alert]	[Fact or assessment]
[Time]	[Device / account]	[Observed activity]	[Log / packet / alert]	[Fact or assessment]
[Time]	[Device / account]	[Observed activity]	[Log / packet / alert]	[Fact or assessment]

12. Troubleshooting and technical cautions
Problem	What to check
Kali cannot reach Windows	Check both VMs are attached to the same host-only/internal network, verify IP/subnet, check Windows firewall and VirtualBox adapter state.
Nmap shows no useful results	Confirm target IP, route, VM network mode and whether the endpoint is reachable. A firewall may filter probes.
Wireshark shows no packets	Select the correct interface, confirm the VMs share a network and generate traffic during capture.
Sysmon log is missing	Check Sysmon service state, event log name, installation and configuration.
Expected Sysmon event is absent	Check whether that event type is enabled and not excluded by configuration.
PowerShell command returns access denied	Check whether the command requires elevated permissions; do not bypass organisational controls.
Defender query returns no results	Check device onboarding, licensing, permissions, table availability, time range and device name.
Events appear out of order	Check time zones, clock synchronisation, ingestion delay and event timestamps.

KQL schema caution: Advanced Hunting table fields can vary by product schema and tenant. If a query fails, inspect the table schema in the portal and adjust the field names. A query returning no rows does not prove the activity did not happen.

Windows 10 lifecycle caution: Windows 10 standard support ended on 14 October 2025 for most editions. For a current lab, use a supported and appropriately licensed Windows version where practical. Keep lab VMs isolated and patched.

Appendix A — Quick command reference
Kali Linux
BASH
ip -br addr
ip route
ss -tulpen
nmap --version
nmap -sT -sV WINDOWS-LAB-IP -oN nmap-report.txt
sudo tcpdump -i INTERFACE -nn 'port 53'
wireshark
Windows PowerShell
POWERSHELL
hostname
whoami
Get-NetIPConfiguration
Get-NetTCPConnection
Get-Process
Get-CimInstance Win32_Process
Get-Service
Get-LocalUser
Get-WinEvent -ListLog *Sysmon*
Get-FileHash PATH -Algorithm SHA256
Defender XDR KQL
KQL
DeviceProcessEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName, FileName
| order by Timestamp desc

DeviceNetworkEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, RemoteIP, RemotePort,
    InitiatingProcessFileName
| order by Timestamp desc

DeviceLogonEvents
| where Timestamp > ago(24h)
| project Timestamp, DeviceName, AccountName,
    ActionType, RemoteIP, LogonType
| order by Timestamp desc
Appendix B — Official documentation
•	Nmap Reference Guide — https://nmap.org/book/man.html
•	Wireshark User's Guide — https://www.wireshark.org/docs/wsug_html_chunked/
•	Microsoft Sysmon documentation — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
•	PowerShell documentation — https://learn.microsoft.com/en-us/powershell/
•	Microsoft Defender XDR documentation — https://learn.microsoft.com/en-us/defender/
•	Microsoft Defender XDR Advanced Hunting — https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview

Final objective: Become an analyst who can explain the purpose of each tool, perform a controlled investigation, interpret output, correlate evidence, recognise limitations and communicate a defensible conclusion. Technical commands are only useful when they support sound investigative reasoning.

