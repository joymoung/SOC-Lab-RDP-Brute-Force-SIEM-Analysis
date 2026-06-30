import { LabParameters, SecurityLogEvent } from './types';
import { formatTime } from './templates';

/**
 * Generate a list of realistic event logs for the RDP brute force sequence
 */
export function generateMockLogs(params: LabParameters): SecurityLogEvent[] {
  const events: SecurityLogEvent[] = [];
  const baseTime = new Date(params.incidentTime);

  // 1. Generate background noise (Standard logs prior to attack)
  const normTime1 = new Date(baseTime.getTime() - 40 * 60 * 1000); // -40 mins
  events.push({
    id: 'evt-001',
    timestamp: normTime1.toISOString().replace('T', ' ').substring(0, 19),
    eventId: 4624,
    status: 'SUCCESS',
    sourceIp: '10.0.1.50',
    targetUser: 'SYSTEM',
    workstation: params.victimHostname,
    logonType: 0,
    description: 'An account was successfully logged on. Logon Type: 5 (Service). Privileges: SeBackupPrivilege...',
  });

  const normTime2 = new Date(baseTime.getTime() - 25 * 60 * 1000); // -25 mins
  events.push({
    id: 'evt-002',
    timestamp: normTime2.toISOString().replace('T', ' ').substring(0, 19),
    eventId: 4624,
    status: 'SUCCESS',
    sourceIp: '10.0.1.100',
    targetUser: 'sysadmin_backup',
    workstation: 'WIN-MGMT-WORK02',
    logonType: 3,
    description: 'An account was successfully logged on. Logon Type: 3 (Network). Authentication Package: Kerberos.',
  });

  // 2. Generate the RDP Brute Force failed login logs (Event 4625)
  // We'll generate a staggered progression leading to the incident time
  const totalFailed = params.failedAttemptsCount;
  const attackDurationMs = params.timeWindowMinutes * 60 * 1000;
  
  for (let i = 0; i < totalFailed; i++) {
    // Distribute failures across the duration leading up to 1 second before the breach
    const ratio = i / totalFailed;
    const offsetMs = -attackDurationMs + (ratio * attackDurationMs) - 1000 - Math.random() * 500;
    const logTime = new Date(baseTime.getTime() + offsetMs);
    
    // Choose common failure statuses
    const failureReasons = [
      'Status: 0xC000006A (User name correct, but password is incorrect)',
      'Status: 0xC000006A (User name correct, but password is incorrect)',
      'Status: 0xC000006D (Unknown user name or bad password)',
    ];
    const reason = failureReasons[i % failureReasons.length];

    events.push({
      id: `fail-${1000 + i}`,
      timestamp: logTime.toISOString().replace('T', ' ').substring(0, 19),
      eventId: 4625,
      status: 'FAILURE',
      sourceIp: params.attackerIp,
      targetUser: params.targetUser,
      workstation: 'KALI-RD-CRACK',
      logonType: 10,
      description: `An account failed to log on. Logon Type: 10 (RemoteInteractive). Sub Status: 0xC000006A. Failure Information: ${reason}. Caller Process: C:\\Windows\\System32\\svchost.exe.`,
    });
  }

  // 3. Generate the breach success event (Event 4624) at the incident time
  events.push({
    id: 'breach-success',
    timestamp: baseTime.toISOString().replace('T', ' ').substring(0, 19),
    eventId: 4624,
    status: 'SUCCESS',
    sourceIp: params.attackerIp,
    targetUser: params.targetUser,
    workstation: 'KALI-RD-CRACK',
    logonType: 10,
    description: `An account was successfully logged on. Subject: Security ID: NULL SID. New Logon: Security ID: ${params.domainName}\\${params.targetUser}, Logon ID: 0x3F4119. Logon Type: 10 (RemoteInteractive). Logon Process: User32. Authentication Package: Negotiate.`,
  });

  // 4. Generate post-compromise reconnaissance commands (Sysmon Event ID 1)
  const cmdTimes = [15, 45, 90, 140, 210, 270];
  const postCompromiseCmds = [
    { cmd: 'whoami', img: 'whoami.exe' },
    { cmd: 'net user /domain', img: 'net.exe' },
    { cmd: 'net group "Domain Admins" /domain', img: 'net.exe' },
    { cmd: 'ipconfig /all', img: 'ipconfig.exe' },
    { cmd: 'nltest /dclist:', img: 'nltest.exe' },
    { cmd: 'arp -a', img: 'arp.exe' },
  ];

  postCompromiseCmds.forEach((cmdObj, index) => {
    const offsetSec = cmdTimes[index] || (index * 60);
    const cmdTime = new Date(baseTime.getTime() + offsetSec * 1000);
    events.push({
      id: `sysmon-${index}`,
      timestamp: cmdTime.toISOString().replace('T', ' ').substring(0, 19),
      eventId: 4688, // We can represent Process Creation as EventId 4688 (which maps to Sysmon EventId 1)
      status: 'SUCCESS',
      sourceIp: params.victimIp,
      targetUser: params.targetUser,
      workstation: params.victimHostname,
      logonType: 10, // Executed under session
      description: `Sysmon Event ID 1: Process Creation. Image: C:\\Windows\\System32\\${cmdObj.img}. CommandLine: ${cmdObj.cmd}. ParentImage: C:\\Windows\\explorer.exe. User: ${params.domainName}\\${params.targetUser}.`,
    });
  });

  // Sort events by timestamp in ascending order
  return events.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
}

/**
 * Filter logs based on query context to simulate a Splunk search
 */
export function searchMockLogs(logs: SecurityLogEvent[], queryText: string): SecurityLogEvent[] {
  const cleanQuery = queryText.toLowerCase().trim();
  
  if (!cleanQuery || cleanQuery === '*' || cleanQuery === 'index=security') {
    return logs;
  }

  // Basic parsing for common threat hunt terms
  const filters: ((evt: SecurityLogEvent) => boolean)[] = [];

  // Parse EventCode
  if (cleanQuery.includes('eventcode=')) {
    const match = cleanQuery.match(/eventcode=(\d+)/i);
    if (match) {
      const code = parseInt(match[1]);
      filters.push(evt => evt.eventId === code);
    }
  }

  // Parse Logon_Type
  if (cleanQuery.includes('logon_type=')) {
    const match = cleanQuery.match(/logon_type=(\d+)/i);
    if (match) {
      const type = parseInt(match[1]);
      filters.push(evt => evt.logonType === type);
    }
  }

  // Parse EventCode OR matching (like EventCode=4625 OR EventCode=4624)
  if (cleanQuery.includes('(eventcode=4625 or eventcode=4624)')) {
    filters.push(evt => evt.eventId === 4625 || evt.eventId === 4624);
  }

  // Parse User or targetUser filters
  if (cleanQuery.includes('administrator') || cleanQuery.includes('user=')) {
    filters.push(evt => evt.targetUser.toLowerCase().includes('admin'));
  }

  // Search keyword search helper
  if (filters.length === 0) {
    // Generic text filter if no specific structured queries match
    return logs.filter(evt => 
      evt.sourceIp.toLowerCase().includes(cleanQuery) ||
      evt.targetUser.toLowerCase().includes(cleanQuery) ||
      evt.eventId.toString().includes(cleanQuery) ||
      evt.description.toLowerCase().includes(cleanQuery) ||
      evt.workstation.toLowerCase().includes(cleanQuery)
    );
  }

  // Apply all filters (AND behavior)
  let results = logs;
  filters.forEach(filterFn => {
    results = results.filter(filterFn);
  });

  return results;
}
