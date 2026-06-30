import { LabParameters } from './types';

/**
 * Format date string
 */
export function formatTime(timeStr: string, offsetSec: number = 0): string {
  try {
    const d = new Date(timeStr);
    if (isNaN(d.getTime())) return timeStr;
    d.setSeconds(d.getSeconds() + offsetSec);
    return d.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
  } catch (e) {
    return timeStr;
  }
}

/**
 * Deliverable 1: LAB ARCHITECTURE SETUP (Markdown)
 */
export function generateLabSetupMarkdown(params: LabParameters): string {
  const incidentDate = params.incidentTime.split('T')[0] || '2026-06-30';
  
  return `# Lab Architecture Setup: RDP Brute Force Detection & Threat Hunting

This document outlines the architectural setup and log forwarding configuration of the simulated security laboratory environment. The purpose of this lab is to model, detect, and analyze an external Remote Desktop Protocol (RDP) Brute Force attack targeting a Windows Server Domain Controller, and to ingest logs into a centralized Splunk SIEM for threat hunting and correlation.

---

## 1. Laboratory Topology & Components

The lab environment was constructed in a segregated Virtual Private Cloud (VPC) sandbox utilizing three primary node environments:

| Node Name | OS Platform | Role / Purpose | IP Address | Host Security Agent / Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Attack Host** | Kali Linux 2024.1 | External threat actor executing active directory recon and RDP brute-force attacks | \`${params.attackerIp}\` | Hydra, Crowbar, Nmap, Rdesktop |
| **Victim Server** | \`${params.osVersion}\` | Active Directory Domain Controller (DC) hosting critical resources with RDP exposed | \`${params.victimIp}\` | Splunk Universal Forwarder, Sysmon, Event Log Forwarding |
| **SIEM Server** | Linux Ubuntu Server (Splunk Enterprise) | Log ingestion, parsing, correlation engine, and Threat Hunt search platform | \`10.0.0.10\` | Splunk Enterprise Daemon, Splunk Web (Port 8000) |

\`\`\`
   +-----------------------+
   |   Kali Linux Attack   | (IP: ${params.attackerIp})
   |       Machine         |
   +-----------+-----------+
               | (RDP Brute Force over WAN/VPN)
               v
   +-----------+-----------+
   |   Virtual Gateway/FW  | (Ingress NAT Routing Port 3389)
   +-----------+-----------+
               |
               v
   +-----------+-----------+
   |   ${params.victimHostname}   | (IP: ${params.victimIp})
   | Windows Domain Controller| 
   |                           |
   | +-----------------------+ |
   | | Splunk Forwarder      | | (Sends Event ID 4625, 4624 & Sysmon Logs)
   | +-----------+-----------+ |
   +-------------|-------------+
                 | (Encrypted Log Forwarding - TCP Port 9997)
                 v
   +-----------+-----------+
   |  Splunk SIEM Ingest   | (IP: 10.0.0.10 - TCP Port 8000 UI)
   |     Service Engine    |
   +-----------------------+
\`\`\`

---

## 2. Windows Event Logging and Auditing Policy Setup

To capture authentication failures and successes, the Group Policy Object (GPO) on the Windows Server was configured with strict security auditing settings:

1. **Local Security Policy Configuration**:
   * Navigate to: \`Computer Configuration\\Windows Settings\\Security Settings\\Local Policies\\Audit Policy\`
   * Set **Audit logon events** to: \`Success, Failure\`
   * Set **Audit account logon events** to: \`Success, Failure\`

2. **Advanced Audit Policy Configuration** (Recommended for modern Windows Server):
   * Navigate to: \`Security Settings\\Advanced Audit Policy Configuration\\System Audit Policies\`
   * **Logon/Logoff** -> **Audit Logon**: Set to \`Success & Failure\` (Generates Event ID 4624 and 4625)
   * **Account Logon** -> **Audit Credential Validation**: Set to \`Success & Failure\`

3. **System Monitor (Sysmon) Installation**:
   * Sysmon was deployed alongside Microsoft's SwiftOnSecurity configuration template to capture process creations (Event ID 1) and network connections (Event ID 3):
     \`\`\`cmd
     sysmon.exe -i sysmonconfig-export.xml
     \`\`\`

---

## 3. Splunk Universal Forwarder Configuration

The Splunk Universal Forwarder was installed on **${params.victimHostname} (\`${params.victimIp}\`)** to ship security and system telemetry to the Splunk Indexer over port \`9997\`.

### inputs.conf Configuration
Located at: \`C:\\Program Files\\SplunkUniversalForwarder\\etc\\system\\local\\inputs.conf\`
This configuration actively targets the Windows Security Event Log channel and Microsoft Sysmon telemetry:

\`\`\`ini
[default]
host = ${params.victimHostname}

[WinEventLog://Security]
disabled = 0
start_from = oldest
current_only = 0
evt_resolve_ad_obj = 1
checkpointInterval = 5
index = security
renderXml = true

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
start_from = oldest
current_only = 0
checkpointInterval = 5
index = security
renderXml = true
\`\`\`

### outputs.conf Configuration
Located at: \`C:\\Program Files\\SplunkUniversalForwarder\\etc\\system\\local\\outputs.conf\`
Points the active logging stream directly to the SIEM receiving queue:

\`\`\`ini
[tcpout]
defaultGroup = splunk_indexer

[tcpout:splunk_indexer]
server = 10.0.0.10:9997
sslVerifyServerCert = false
\`\`\`

---

## 4. SIEM Verification & Ingestion Test

To verify the pipeline before initiating the attack simulation, the following query was executed on the Splunk Search Head:

\`\`\`splunk
index=security host="${params.victimHostname}"
| stats count by sourcetype, SourceName
\`\`\`

**Inbound Telemetry Confirmed**:
* \`sourcetype="XmlWinEventLog:Security"\` — Active ingestion of login/logout transactions.
* \`sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"\` — Active ingestion of process activity.
`;
}

/**
 * Deliverable 2: DETECTION RULE EXPORT (JSON)
 */
export function generateDetectionRuleJson(params: LabParameters): string {
  const ruleJson = {
    "$schema": "https://raw.githubusercontent.com/splunk/security-content/develop/schemas/correlation_rule.schema.json",
    "name": "RDP Brute Force with Successful Logon (RDP Credential Stuffing)",
    "id": "c6bebc63-dbe6-44b4-82a6-2f0808381861",
    "version": 1,
    "description": `Detects multiple failed RDP authentication attempts (Event ID 4625, Logon Type 10) followed by a successful authentication (Event ID 4624) from the same source IP address within a ${params.timeWindowMinutes}-minute window. This indicates a high-probability successful credential stuffing or brute force event.`,
    "author": "M.Sc. Cyber Security Analyst",
    "creation_date": params.incidentTime.split('T')[0],
    "severity": "critical",
    "status": "production",
    "parameters": {
      "failed_attempts_threshold": params.ruleThreshold,
      "time_window_seconds": params.timeWindowMinutes * 60,
      "monitored_logon_type": 10
    },
    "correlation_query": `index=security sourcetype="XmlWinEventLog:Security" (EventCode=4625 OR EventCode=4624) Logon_Type=10\n| stats \n    count(eval(EventCode=4625)) as failures, \n    count(eval(EventCode=4624)) as successes, \n    min(eval(EventCode=4625, _time)) as first_failed_attempt, \n    max(eval(EventCode=4624, _time)) as success_attempt \n    by IpAddress, TargetUserName\n| where failures >= ${params.ruleThreshold} AND successes > 0 AND success_attempt > first_failed_attempt\n| eval duration = success_attempt - first_failed_attempt\n| where duration <= ${params.timeWindowMinutes * 60}\n| eval duration_formatted = tostring(duration, "duration")\n| fieldformat first_failed_attempt = strftime(first_failed_attempt, "%Y-%m-%d %H:%M:%S")\n| fieldformat success_attempt = strftime(success_attempt, "%Y-%m-%d %H:%M:%S")`,
    "mitre_attack": [
      {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "subtechnique": "Password Guessing",
        "id": "T1110.001"
      },
      {
        "tactic": "Lateral Movement",
        "technique": "Use Alternate Authentication Material",
        "subtechnique": "Remote Desktop Protocol",
        "id": "T1021.001"
      }
    ],
    "incident_response_playbook": {
      "sla_minutes": 15,
      "severity_score": 95,
      "recommended_actions": [
        `Isolate the target asset (${params.victimHostname} / ${params.victimIp}) immediately from the network.`,
        `Identify the compromised account (${params.targetUser}) and initiate a forced global session reset and active directory password change.`,
        `Deploy an explicit null/drop rule on the perimeter firewall targeting the source attacker IP address (${params.attackerIp}).`,
        "Enforce Account Lockout Policy across the domain to mitigate automated authentication fuzzing.",
        "Query downstream Sysmon and Windows Event Logs for post-compromise activity (Event Code 4688, Event ID 1) from the compromised account."
      ]
    },
    "alert_actions": {
      "email": {
        "to": "soc-alerts@company.com",
        "subject": "CRITICAL: Successful RDP Brute Force Breach Detected on host $result.Computer$"
      },
      "automated_orchestration_soar": {
        "trigger_playbook": "Block_IP_And_Isolate_Host",
        "pass_variables": [
          "IpAddress",
          "Computer"
        ]
      }
    }
  };

  return JSON.stringify(ruleJson, null, 2);
}

/**
 * Deliverable 3: THREAT HUNT QUERY LOG (Markdown)
 */
export function generateThreatHuntMarkdown(params: LabParameters): string {
  return `# Threat Hunting Query Log: Active Directory Credential Abuse

This log catalogs specific Splunk Search Processing Language (SPL) queries developed to proactively hunt for and analyze the RDP Brute Force campaign. It details the logic, indicators of compromise (IoCs), and targeted fields for each query.

---

## Query 1: High-Volume Failed RDP Logons (Active Fuzzing Recon)

### Splunk SPL Query
\`\`\`splunk
index=security sourcetype="XmlWinEventLog:Security" EventCode=4625 Logon_Type=10
| stats count as failed_attempts, values(TargetUserName) as targeted_users, values(WorkstationName) as source_workstations, min(_time) as first_seen, max(_time) as last_seen by IpAddress
| where failed_attempts >= ${params.ruleThreshold}
| eval duration_seconds = last_seen - first_seen
| sort - failed_attempts
| fieldformat first_seen = strftime(first_seen, "%Y-%m-%d %H:%M:%S")
| fieldformat last_seen = strftime(last_seen, "%Y-%m-%d %H:%M:%S")
\`\`\`

### Plain-English Explanation
This query scans the security event index specifically for Windows Event ID **4625 (An account failed to log on)** that occurred via **Logon Type 10 (RemoteInteractive / RDP)**.
* It aggregates the log telemetry by the attacker's source IP address (\`IpAddress\`).
* It counts the total volume of failures, extracts list representations of targeted user accounts and host workstation names, and calculates the timestamp span (\`duration_seconds\`).
* A threshold filters out normal user typos, showing only source IPs with **at least ${params.ruleThreshold} failed attempts**. This highlights external bots or adversaries fuzzed across multiple AD user accounts.

---

## Query 2: The Correlation Query - Successful RDP Brute Force

### Splunk SPL Query
\`\`\`splunk
index=security sourcetype="XmlWinEventLog:Security" (EventCode=4625 OR EventCode=4624) Logon_Type=10
| stats 
    count(eval(EventCode=4625)) as failures, 
    count(eval(EventCode=4624)) as successes, 
    min(eval(EventCode=4625, _time)) as first_failed_attempt, 
    max(eval(EventCode=4624, _time)) as successful_attempt 
    by IpAddress, TargetUserName
| where failures >= ${params.ruleThreshold} AND successes > 0 AND successful_attempt > first_failed_attempt
| eval duration_seconds = successful_attempt - first_failed_attempt
| where duration_seconds <= ${params.timeWindowMinutes * 60}
| sort - failures
| fieldformat first_failed_attempt = strftime(first_failed_attempt, "%Y-%m-%d %H:%M:%S")
| fieldformat successful_attempt = strftime(successful_attempt, "%Y-%m-%d %H:%M:%S")
\`\`\`

### Plain-English Explanation
This threat hunting query is the core correlation logic designed to expose a completed breach sequence.
* It selects both failed (**4625**) and successful (**4624**) Remote Interactive (RDP / **Logon_Type=10**) events from the same source IP (\`IpAddress\`) targeting the same victim user account (\`TargetUserName\`).
* It checks if the source IP accumulated a brute-force pattern (**>= ${params.ruleThreshold} failed attempts**) and eventually registered a **successful logon**.
* It ensures the successful login happened *after* the initial failure loop and calculates the exact duration of the attack.
* By applying the time-window constraint (**<= ${params.timeWindowMinutes * 60} seconds**), it filters out slow long-term credentials changes and flags immediate threat activity (e.g., automated RDP cracking tools succeeding in breaking the policy).

---

## Query 3: Post-Compromise Process Telemetry (Sysmon Hunting)

### Splunk SPL Query
\`\`\`splunk
index=security sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (User="*\\\\${params.targetUser}" OR User="${params.targetUser}")
| eval process_age = _time
| search Image IN ("*\\\\cmd.exe", "*\\\\powershell.exe", "*\\\\whoami.exe", "*\\\\net.exe", "*\\\\nltest.exe", "*\\\\vssadmin.exe", "*\\\\arp.exe", "*\\\\sc.exe")
| table _time, host, User, Image, CommandLine, ParentImage, ProcessId
| sort _time
| fieldformat _time = strftime(_time, "%Y-%m-%d %H:%M:%S")
\`\`\`

### Plain-English Explanation
Once an adversary successfully gains access via RDP, they operate in the context of the compromised user session. This query hunts for suspicious process telemetry on the target host.
* It searches Microsoft Sysmon Event ID **1 (Process Creation)** specifically executed by the compromised account (\`User="${params.targetUser}"\`).
* It utilizes a wildcard command lookup filter (\`Image\`) to identify common hands-on-keyboard adversary execution binaries (e.g., directory enumeration, credential harvesting, shadow copy deletion, or user privilege escalation via Windows built-ins like \`net\`, \`whoami\`, or \`powershell\`).
* Running this query in a 1-hour buffer following the breach allows analysts to build a detailed forensic timeline of post-exploit actions (e.g., establishing persistence or dumping passwords).
`;
}

/**
 * Deliverable 4: INCIDENT RESPONSE REPORT (Markdown)
 */
export function generateIncidentReportMarkdown(params: LabParameters): string {
  const breachTime = formatTime(params.incidentTime, 0);
  const firstFailTime = formatTime(params.incidentTime, -(params.timeWindowMinutes * 60));
  const containmentTime = formatTime(params.incidentTime, 1200); // +20 mins
  
  return `# INCIDENT RESPONSE REPORT: RDP BRUTE FORCE AND DOMAIN ACQUISITION
**Security Operations Center (SOC) - Tactical Incident File**

| Incident ID | Severity Level | Target Asset | Compromised Account |
| :--- | :--- | :--- | :--- |
| **INC-2026-8809** | **CRITICAL (P1)** | \`${params.victimHostname}\` (\`${params.victimIp}\`) | \`${params.targetUser}\` |

---

## 1. Executive Summary

On **${formatTime(params.incidentTime, 0).split(' ')[0]}**, the corporate Security Operations Center (SOC) detected a critical credential-stuffing and RDP brute-force incident originating from an external network actor at IP address **${params.attackerIp}**. 

The threat actor engaged in a high-velocity automated login scan targeting the Domain Controller **${params.victimHostname}**'s administrative credentials. Over a span of several minutes, the attacker generated **${params.failedAttemptsCount} failed logon events** (Windows Event Code 4625) before successfully identifying the correct password, resulting in a successful authentication event (Event Code 4624) at **${breachTime}**.

The incident was triaged as a active Host Compromise. SOC analyst containment playbooks were executed within **20 minutes**, successfully isolating the domain controller from external routing, terminating all compromised Active Directory administrative sessions, and preventing lateral movement or ransomware deployment across the active network.

---

## 2. Technical Attack Analysis

### 2.1 Timeline of Events (UTC)

* **${firstFailTime}** - **Attacker Recon & Attack Initialization**: Attacker IP \`${params.attackerIp}\` initiated rapid port sweeps and RDP handshakes targeting port \`3389\` of host \`${params.victimHostname}\` (\`${params.victimIp}\`).
* **${firstFailTime}** - **High-Volume Brute Force Fuzzing**: First logged RDP logon failure (Event ID 4625, Logon Type 10) occurs under the user profile \`${params.targetUser}\`. Velocity registered at approximately 30-50 authentications per minute.
* **${formatTime(params.incidentTime, -10)}** - **Accumulated Threshold Breach**: Fuzzing scans exceed the corporate threshold of ${params.ruleThreshold} failures. SIEM registers warning flags.
* **${breachTime}** - **Breach / Successful Logon**: Adversary successfully authenticates (Event ID 4624, Logon Type 10) as \`${params.targetUser}\` from the same IP \`${params.attackerIp}\`.
* **${formatTime(params.incidentTime, 12)}** - **SIEM Alert Triggered**: SOC SIEM Correlation Rule fires, escalating INC-2026-8809 to P1 Critical status. Lead SOC Incident Commander assigned.
* **${formatTime(params.incidentTime, 120)}** - **Hands-on-Keyboard Discovery**: Adversary executes system enumeration binaries (Sysmon Process ID 1: \`whoami.exe\`, \`net.exe group "Domain Admins"\`).
* **${containmentTime}** - **Incident Containment & Active Isolation**: Host is isolated from network, attacker IP is blacklisted at the gateway firewall, and Active Directory session lockout is triggered.

### 2.2 Attack Source Profile
* **Attacker IP Address**: \`${params.attackerIp}\`
* **Threat Intel Classification**: Associated with known ${params.attackerLocation} node. Marked as malicious on open-source intelligence feeds (OSINT).
* **Target Interface**: Remote Desktop Protocol (RDP) Service, Port 3389.

---

## 3. Incident Response & Containment Workflow

Following NIST SP 800-61 r2 Guidelines, the incident was managed via the following lifecycle:

\`\`\`
  +--------------+     +-------------------+     +---------------------+
  |  DETECTION   | --> |    CONTAINMENT    | --> |     ERADICATION     |
  | SIEM Alert   |     | Host Isolation    |     | PW Resets, AD Audit |
  +--------------+     +-------------------+     +---------------------+
\`\`\`

### 3.1 Containment Actions
1. **Network Segregation (Host Isolation)**: 
   The host \`${params.victimHostname}\` (\`${params.victimIp}\`) was software-isolated using the Endpoint Detection & Response (EDR) agent utility, terminating all remote network connectivity except for secure SOC management relays.
2. **Attacker Ingress Blocking**:
   An explicit edge-firewall drop rule was deployed across all corporate external perimeter gateways targeting the malicious subnet:
   \`\`\`bash
   iptables -A INPUT -s ${params.attackerIp} -j DROP
   \`\`\`
3. **Session Termination & AD Account Lockout**:
   Forced termination of all active remote interactive sessions on \`${params.victimHostname}\`. The Active Directory user \`${params.targetUser}\` password was reset immediately to a 24-character randomly generated string, and the user profile was locked globally.

### 3.2 Eradication & Recovery
1. **Malicious Process Eviction**: EDR scanned the DC memory space, terminating anomalous processes initiated by the compromised account post-logon. No persistent remote-access trojans (RATs) or registry modifications were discovered.
2. **Log Verification**: Audited event logs to confirm that zero lateral movement attempts succeeded from \`${params.victimHostname}\` to neighboring network segments.
3. **OS Restoration**: Restored local Registry GPO configurations to baseline and authorized host reconnect.

---

## 4. Recommended Security Hardening (SOC Playbook updates)

To mitigate subsequent credential-stuffing exposure, the following hardening controls are mandated for deployment:

1. **Enforce Network Level Authentication (NLA)**:
   Ensure RDP connection requests are audited and verified prior to full session handshake rendering:
   * **GPO path**: \`Computer Configuration\\Policies\\Administrative Templates\\Windows Components\\Remote Desktop Services\\Remote Desktop Session Host\\Security\` -> Set **Require user authentication for remote connections by using Network Level Authentication** to **Enabled**.

2. **Establish Domain Account Lockout Policy**:
   Mitigate persistent fuzzing by locking targets after 5 sequential failures:
   * **Threshold**: 5 Invalid logon attempts.
   * **Duration**: Lockout duration of 30 minutes.

3. **Restrict RDP Gateway Exposure**:
   * Immediately remove raw RDP (TCP Port 3389) exposures to the external internet.
   * Mandate the use of an Enterprise VPN tunnel with multi-factor authentication (MFA) or an identity-aware Zero Trust Network Access (ZTNA) proxy prior to RDP accessibility.

4. **Multi-Factor Authentication (MFA)**:
   * Implement Duo Security, Microsoft Authenticator, or physical YubiKeys for all interactive administrative logins.
`;
}
