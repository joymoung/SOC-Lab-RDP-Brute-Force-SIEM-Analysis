export interface LabParameters {
  attackerIp: string;
  attackerLocation: string;
  victimIp: string;
  victimHostname: string;
  targetUser: string;
  failedAttemptsCount: number;
  timeWindowMinutes: number;
  incidentTime: string;
  domainName: string;
  osVersion: string;
  siemPlatform: string;
  ruleThreshold: number;
}

export interface SecurityLogEvent {
  timestamp: string;
  eventId: number;
  status: 'SUCCESS' | 'FAILURE';
  sourceIp: string;
  targetUser: string;
  workstation: string;
  logonType: number;
  description: string;
  id: string;
}

export interface SplunkQuery {
  id: string;
  name: string;
  description: string;
  query: string;
  explanation: string;
  expectedResultDesc: string;
}
