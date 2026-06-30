import { useState, useEffect } from 'react';
import { 
  Shield, 
  Settings, 
  Terminal, 
  FileText, 
  Database, 
  AlertTriangle, 
  Play, 
  Check, 
  Copy, 
  Download, 
  FileCode, 
  Server, 
  Laptop, 
  Activity,
  ArrowRight,
  RefreshCw,
  HelpCircle,
  ExternalLink,
  ShieldCheck,
  Cpu
} from 'lucide-react';
import { LabParameters } from './types';
import NetworkTopology from './components/NetworkTopology';
import SplunkConsole from './components/SplunkConsole';
import { 
  generateLabSetupMarkdown, 
  generateDetectionRuleJson, 
  generateThreatHuntMarkdown, 
  generateIncidentReportMarkdown,
  formatTime 
} from './templates';

export default function App() {
  // Core configuration states
  const [params, setParams] = useState<LabParameters>({
    attackerIp: '185.220.101.5',
    attackerLocation: 'Tor Exit Node / UNC2452 Group',
    victimIp: '10.0.0.4',
    victimHostname: 'WIN-SRV22-ADDC1',
    targetUser: 'Administrator',
    failedAttemptsCount: 142,
    timeWindowMinutes: 5,
    incidentTime: '2026-06-30T04:12:15',
    domainName: 'CONTOSO.LOCAL',
    osVersion: 'Windows Server 2022 Datacenter',
    siemPlatform: 'Splunk Enterprise',
    ruleThreshold: 10,
  });

  // UI state managers
  const [activeTab, setActiveTab] = useState<'simulation' | 'lab_setup' | 'detection_rule' | 'threat_hunt' | 'ir_report'>('simulation');
  const [copiedStatus, setCopiedStatus] = useState<{ [key: string]: boolean }>({});
  
  // Simulation states
  const [isSimulating, setIsSimulating] = useState(false);
  const [simulationPhase, setSimulationPhase] = useState<'idle' | 'failed_attempts' | 'breach' | 'post_recon' | 'contained'>('idle');
  const [simTerminalLines, setSimTerminalLines] = useState<string[]>([]);

  // Simulation parameters updates
  const updateParam = (key: keyof LabParameters, value: any) => {
    setParams(prev => ({
      ...prev,
      [key]: value
    }));
  };

  // Set predefined target campaigns
  const applyPreset = (presetType: 'apt' | 'lateral' | 'bot') => {
    if (presetType === 'apt') {
      setParams({
        attackerIp: '185.220.101.5',
        attackerLocation: 'Tor Exit Node / UNC2452 Group',
        victimIp: '10.0.0.4',
        victimHostname: 'WIN-SRV22-ADDC1',
        targetUser: 'Administrator',
        failedAttemptsCount: 142,
        timeWindowMinutes: 5,
        incidentTime: '2026-06-30T04:12:15',
        domainName: 'CONTOSO.LOCAL',
        osVersion: 'Windows Server 2022 Datacenter',
        siemPlatform: 'Splunk Enterprise',
        ruleThreshold: 10,
      });
    } else if (presetType === 'lateral') {
      setParams({
        attackerIp: '10.0.2.35',
        attackerLocation: 'Compromised Workstation (Finance)',
        victimIp: '10.0.0.12',
        victimHostname: 'WIN-SRV22-SQL01',
        targetUser: 'db_service_admin',
        failedAttemptsCount: 48,
        timeWindowMinutes: 10,
        incidentTime: '2026-06-30T10:45:00',
        domainName: 'CONTOSO.LOCAL',
        osVersion: 'Windows Server 2019 Standard',
        siemPlatform: 'Splunk Enterprise',
        ruleThreshold: 5,
      });
    } else if (presetType === 'bot') {
      setParams({
        attackerIp: '45.142.120.88',
        attackerLocation: 'Mirai-Variant Botnet Node (Netherlands)',
        victimIp: '192.168.1.100',
        victimHostname: 'WIN-EDGE-DMZWEB',
        targetUser: 'guest',
        failedAttemptsCount: 520,
        timeWindowMinutes: 3,
        incidentTime: '2026-06-30T13:02:10',
        domainName: 'WORKGROUP',
        osVersion: 'Windows Server 2022 Datacenter',
        siemPlatform: 'Splunk Enterprise',
        ruleThreshold: 25,
      });
    }
    // Restart simulation to clear any active state
    setSimulationPhase('idle');
    setIsSimulating(false);
    setSimTerminalLines([]);
  };

  // Triggering the attack timeline simulation flow
  const handleStartSimulation = () => {
    if (isSimulating) return;
    setIsSimulating(true);
    setSimulationPhase('failed_attempts');
    setSimTerminalLines([
      `[+] Initializing attack sequence from Kali Console: ${params.attackerIp}`,
      `[+] Targeting RDP service on victim ${params.victimIp} (Port 3389)`,
      `[+] Starting automated login dictionary audit (hydra -l ${params.targetUser} -P rockyou_top100.txt rdp://${params.victimIp})`,
    ]);

    // Timer phase 1: failed attempts
    setTimeout(() => {
      setSimulationPhase('failed_attempts');
      setSimTerminalLines(prev => [
        ...prev,
        `[!] Alert: Failure threshold exceeded on host ${params.victimHostname}`,
        `[-] LOGGING: Ingesting ${params.failedAttemptsCount} failed authentication attempts into SIEM...`,
        `[-] Windows Event Code 4625 (Logon Type 10) recorded.`,
      ]);

      // Timer phase 2: Breach success
      setTimeout(() => {
        setSimulationPhase('breach');
        setSimTerminalLines(prev => [
          ...prev,
          `[CRITICAL] BREACH: Correct credential guessed: "${params.targetUser}"`,
          `[+] LOGGING: Inbound Success Logon Event Code 4624 (Logon Type 10)`,
          `[+] Establishing Remote Desktop Interactive session...`,
          `[!] ALERT FIRED: SIEM correlation rule "RDP Brute Force with Successful Logon" triggered (Severity: CRITICAL).`,
        ]);

        // Timer phase 3: Post compromise commands
        setTimeout(() => {
          setSimulationPhase('post_recon');
          setSimTerminalLines(prev => [
            ...prev,
            `[+] Attacker session: hand-on-keyboard interactive discovery:`,
            `    > whoami  --> [${params.domainName}\\${params.targetUser}]`,
            `    > net user /domain --> [Account list fetched]`,
            `    > nltest /dclist: --> [Domain Controller mapped]`,
            `[+] Sysmon Event ID 1 (Process Creation) ingested into Splunk.`,
          ]);

          // Timer phase 4: Contained (Remediation)
          setTimeout(() => {
            setSimulationPhase('contained');
            setSimTerminalLines(prev => [
              ...prev,
              `[+] SOC Remediation Playbook triggered dynamically:`,
              `[+] Action 1: EDR network host isolation completed for ${params.victimHostname}`,
              `[+] Action 2: Edge Firewall blocked attacker IP ${params.attackerIp} on all perimeter ports`,
              `[+] Action 3: Global Active Directory session reset and target account password rotated.`,
              `[SUCCESS] Attack mitigated. Root host isolated. Incident contained in 20 minutes.`,
            ]);
            setIsSimulating(false);
          }, 3500);

        }, 3000);

      }, 3000);

    }, 3000);
  };

  // Helper function to handle clipboard copy
  const handleCopyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedStatus(prev => ({ ...prev, [label]: true }));
    setTimeout(() => {
      setCopiedStatus(prev => ({ ...prev, [label]: false }));
    }, 2000);
  };

  // Helper function to trigger local file downloads
  const handleDownloadFile = (content: string, filename: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  };

  // Gather current dynamic outputs
  const setupMarkdown = generateLabSetupMarkdown(params);
  const ruleJson = generateDetectionRuleJson(params);
  const huntMarkdown = generateThreatHuntMarkdown(params);
  const irReportMarkdown = generateIncidentReportMarkdown(params);

  return (
    <div id="app-root" className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-emerald-500/30 selection:text-emerald-300">
      
      {/* Header Banner */}
      <header className="border-b border-slate-900 bg-slate-950 px-6 py-5 shadow-sm">
        <div className="mx-auto max-w-7xl flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-emerald-950/80 border border-emerald-500/40 text-emerald-400">
              <Shield className="h-6 w-6 animate-pulse" />
            </div>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-slate-100 md:text-xl">
                SOC Lab: RDP Brute Force SIEM Analysis
              </h1>
              <p className="text-xs text-slate-400">
                Interactive Threat Hunting Simulator & Portfolio Deliverables Generator (M.Sc. Cyber Security Portfolio)
              </p>
            </div>
          </div>
          
          {/* Quick download and visual badge */}
          <div className="flex items-center gap-2">
            <span className="hidden md:inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-3 py-1 text-xs font-mono text-slate-300 border border-slate-800">
              <Activity className="h-3 w-3 text-emerald-500" />
              NIST compliant SP 800-61 r2
            </span>
            <button
              onClick={() => {
                handleDownloadFile(setupMarkdown, '1_LAB_ARCHITECTURE_SETUP.md');
                handleDownloadFile(ruleJson, '2_SIEM_DETECTION_RULE.json');
                handleDownloadFile(huntMarkdown, '3_THREAT_HUNT_QUERY_LOG.md');
                handleDownloadFile(irReportMarkdown, '4_INCIDENT_RESPONSE_REPORT.md');
              }}
              className="flex items-center gap-1.5 rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-indigo-500 transition duration-150 shadow"
            >
              <Download className="h-3.5 w-3.5" />
              Download All (.zip equivalent)
            </button>
          </div>
        </div>
      </header>

      {/* Main Container */}
      <main className="mx-auto max-w-7xl px-4 py-6 md:px-6">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          
          {/* LEFT PANEL: CONFIGURATION & PRESETS (4 columns) */}
          <section className="lg:col-span-4 flex flex-col gap-5">
            
            {/* Campaign Presets Block */}
            <div className="rounded-xl border border-slate-900 bg-slate-900/40 p-4">
              <div className="mb-3 flex items-center gap-2 text-slate-300">
                <Cpu className="h-4 w-4 text-emerald-400" />
                <h3 className="font-display text-xs font-bold uppercase tracking-wider">Attack Campaign Presets</h3>
              </div>
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => applyPreset('apt')}
                  className="flex flex-col text-left p-2.5 rounded-lg border border-slate-800 bg-slate-950/60 hover:bg-slate-900 hover:border-emerald-500/40 transition duration-150"
                >
                  <span className="text-xs font-bold text-slate-200">UNC2452 APT Affiliation (External Bot)</span>
                  <span className="text-[10px] text-slate-500 mt-0.5">Tor exit node routing, high-volume fuzzer, targets Domain Controller</span>
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('lateral')}
                  className="flex flex-col text-left p-2.5 rounded-lg border border-slate-800 bg-slate-950/60 hover:bg-slate-900 hover:border-emerald-500/40 transition duration-150"
                >
                  <span className="text-xs font-bold text-slate-200">Insider Threat / Lateral movement sweep</span>
                  <span className="text-[10px] text-slate-500 mt-0.5">Internal subnet IP, targeted fuzzer, targets database administrator account</span>
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('bot')}
                  className="flex flex-col text-left p-2.5 rounded-lg border border-slate-800 bg-slate-950/60 hover:bg-slate-900 hover:border-emerald-500/40 transition duration-150"
                >
                  <span className="text-xs font-bold text-slate-200">Scripted Web Botnet (Guest Sweep)</span>
                  <span className="text-[10px] text-slate-500 mt-0.5">High volume (520+ tries), targets Edge DMZ, guest admin profiles</span>
                </button>
              </div>
            </div>

            {/* Manual Parameter Customizer */}
            <div className="rounded-xl border border-slate-900 bg-slate-900/40 p-5 shadow-md">
              <div className="mb-4 flex items-center gap-2 border-b border-slate-900 pb-3">
                <Settings className="h-4 w-4 text-emerald-400" />
                <h2 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">
                  Parameter Customizer
                </h2>
                <span className="ml-auto rounded-full bg-slate-850 px-2 py-0.5 text-[9px] font-mono text-slate-400 border border-slate-800">
                  Live Updates
                </span>
              </div>

              <div className="flex flex-col gap-4">
                
                {/* Threat Actor Configuration */}
                <div className="border-b border-slate-900 pb-3">
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block mb-2">Threat Actor</span>
                  <div className="grid grid-cols-1 gap-2.5">
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Attacker IP</label>
                      <input 
                        type="text" 
                        value={params.attackerIp}
                        onChange={(e) => updateParam('attackerIp', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Threat Actor Profile</label>
                      <input 
                        type="text" 
                        value={params.attackerLocation}
                        onChange={(e) => updateParam('attackerLocation', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                  </div>
                </div>

                {/* Target Host Configuration */}
                <div className="border-b border-slate-900 pb-3">
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block mb-2">Target Host Env</span>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Host IP</label>
                      <input 
                        type="text" 
                        value={params.victimIp}
                        onChange={(e) => updateParam('victimIp', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Hostname</label>
                      <input 
                        type="text" 
                        value={params.victimHostname}
                        onChange={(e) => updateParam('victimHostname', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Target Account</label>
                      <input 
                        type="text" 
                        value={params.targetUser}
                        onChange={(e) => updateParam('targetUser', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Domain GPO</label>
                      <input 
                        type="text" 
                        value={params.domainName}
                        onChange={(e) => updateParam('domainName', e.target.value)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                  </div>
                </div>

                {/* Audit & SIEM Settings */}
                <div>
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block mb-2">Audit & Thresholds</span>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Failed Logons</label>
                      <input 
                        type="number" 
                        value={params.failedAttemptsCount}
                        onChange={(e) => updateParam('failedAttemptsCount', parseInt(e.target.value) || 0)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Rule Threshold</label>
                      <input 
                        type="number" 
                        value={params.ruleThreshold}
                        onChange={(e) => updateParam('ruleThreshold', parseInt(e.target.value) || 0)}
                        className="w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                      />
                    </div>
                    <div className="col-span-2">
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Detection Window (Min)</label>
                      <input 
                        type="range" 
                        min="1" 
                        max="30" 
                        value={params.timeWindowMinutes}
                        onChange={(e) => updateParam('timeWindowMinutes', parseInt(e.target.value))}
                        className="w-full accent-emerald-500 h-1 bg-slate-800 rounded-lg appearance-none cursor-pointer"
                      />
                      <div className="flex justify-between text-[10px] text-slate-500 font-mono mt-1">
                        <span>1 min</span>
                        <span className="text-emerald-400 font-bold">{params.timeWindowMinutes} minutes correlation window</span>
                        <span>30 min</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Dynamic Information Banner */}
                <div className="rounded-lg bg-indigo-950/20 border border-indigo-900/40 p-3 text-[11px] text-indigo-300">
                  <HelpCircle className="h-4 w-4 inline mr-1 text-indigo-400" />
                  <strong>Zero-Coding Integration:</strong> Editing these fields immediately regenerates all Splunk queries, correlations, and the NIST incident reports across other tabs.
                </div>

              </div>
            </div>
          </section>

          {/* RIGHT WORKSPACE: TABS & ACTION MODULES (8 columns) */}
          <section className="lg:col-span-8 flex flex-col gap-5">
            
            {/* Interactive Workspace Navigation Tabs */}
            <div className="flex overflow-x-auto gap-1 border-b border-slate-900 pb-px scrollbar-none">
              <button
                onClick={() => setActiveTab('simulation')}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider border-b-2 transition-all shrink-0 ${
                  activeTab === 'simulation'
                    ? 'border-emerald-500 text-emerald-400 bg-emerald-950/10'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <Activity className="h-4 w-4" />
                Lab Simulator
              </button>
              <button
                onClick={() => setActiveTab('lab_setup')}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider border-b-2 transition-all shrink-0 ${
                  activeTab === 'lab_setup'
                    ? 'border-emerald-500 text-emerald-400 bg-emerald-950/10'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <FileText className="h-4 w-4" />
                1. Lab Setup (.md)
              </button>
              <button
                onClick={() => setActiveTab('detection_rule')}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider border-b-2 transition-all shrink-0 ${
                  activeTab === 'detection_rule'
                    ? 'border-emerald-500 text-emerald-400 bg-emerald-950/10'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <FileCode className="h-4 w-4" />
                2. SIEM Rule (.json)
              </button>
              <button
                onClick={() => setActiveTab('threat_hunt')}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider border-b-2 transition-all shrink-0 ${
                  activeTab === 'threat_hunt'
                    ? 'border-emerald-500 text-emerald-400 bg-emerald-950/10'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <Database className="h-4 w-4" />
                3. Splunk Hunt (.md)
              </button>
              <button
                onClick={() => setActiveTab('ir_report')}
                className={`flex items-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider border-b-2 transition-all shrink-0 ${
                  activeTab === 'ir_report'
                    ? 'border-emerald-500 text-emerald-400 bg-emerald-950/10'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <AlertTriangle className="h-4 w-4" />
                4. IR Report (.md)
              </button>
            </div>

            {/* TAB CONTENT MODULES */}
            <div className="flex flex-col gap-5 min-h-[400px]">
              
              {/* TAB 1: ACTIVE SIMULATION & EMULATOR */}
              {activeTab === 'simulation' && (
                <div className="flex flex-col gap-5">
                  
                  {/* Network topology visualization */}
                  <NetworkTopology 
                    attackerIp={params.attackerIp}
                    victimIp={params.victimIp}
                    victimHostname={params.victimHostname}
                    siemIp="10.0.0.10"
                    isSimulating={isSimulating}
                    simulationPhase={simulationPhase}
                    targetUser={params.targetUser}
                  />

                  {/* Simulator Controls & Real-time Console */}
                  <div className="grid grid-cols-1 md:grid-cols-12 gap-5">
                    
                    {/* Controls */}
                    <div className="md:col-span-5 rounded-xl border border-slate-900 bg-slate-900/40 p-5 flex flex-col justify-between">
                      <div>
                        <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300 mb-2">Simulate Security Operations</h4>
                        <p className="text-xs text-slate-400 mb-4 leading-relaxed">
                          Initialize the attack chain to watch packets traverse the topology. The attack runs through <strong>Fuzzing</strong>, <strong>Logon Breach (Event 4624)</strong>, and <strong>Interactive Post-Exploitation</strong> before EDR containment playbooks lock down the host.
                        </p>
                      </div>

                      <button
                        type="button"
                        onClick={handleStartSimulation}
                        disabled={isSimulating || simulationPhase === 'contained'}
                        className="w-full flex items-center justify-center gap-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white font-bold text-sm py-3 shadow transition duration-150"
                      >
                        {isSimulating ? (
                          <>
                            <RefreshCw className="h-4 w-4 animate-spin" />
                            Simulation Underway...
                          </>
                        ) : simulationPhase === 'contained' ? (
                          <>
                            <ShieldCheck className="h-4 w-4 text-emerald-400" />
                            Incident Solved
                          </>
                        ) : (
                          <>
                            <Play className="h-4 w-4" />
                            Run Attack Simulation
                          </>
                        )}
                      </button>

                      {simulationPhase === 'contained' && (
                        <button
                          type="button"
                          onClick={() => {
                            setSimulationPhase('idle');
                            setSimTerminalLines([]);
                          }}
                          className="mt-2 text-center text-xs text-slate-500 hover:text-slate-300 font-mono underline"
                        >
                          Reset Lab State
                        </button>
                      )}
                    </div>

                    {/* Console logs output */}
                    <div className="md:col-span-7 rounded-xl border border-slate-950 bg-black p-4 font-mono text-[11px] text-slate-300 flex flex-col min-h-[190px]">
                      <div className="flex items-center justify-between border-b border-slate-900 pb-2 mb-2">
                        <span className="text-slate-500 text-[10px] uppercase font-bold tracking-wider">Attack Terminal (Active)</span>
                        <span className="flex h-1.5 w-1.5 rounded-full bg-red-500 animate-ping"></span>
                      </div>
                      <div className="flex-grow overflow-y-auto max-h-[180px] flex flex-col gap-1 text-slate-400 select-all">
                        {simTerminalLines.length === 0 ? (
                          <span className="text-slate-600 italic">Console ready. Click "Run Attack Simulation" on the left to start telemetry stream.</span>
                        ) : (
                          simTerminalLines.map((line, idx) => (
                            <div 
                              key={idx} 
                              className={
                                line.startsWith('[CRITICAL]') 
                                  ? 'text-red-500 font-bold' 
                                  : line.startsWith('[SUCCESS]') 
                                  ? 'text-emerald-400 font-bold' 
                                  : line.startsWith('[!]')
                                  ? 'text-amber-500 font-semibold'
                                  : 'text-slate-300'
                              }
                            >
                              {line}
                            </div>
                          ))
                        )}
                      </div>
                    </div>

                  </div>

                  {/* Active Splunk Console Emulator */}
                  <div className="border-t border-slate-900 pt-5">
                    <div className="mb-4">
                      <h4 className="font-display text-base font-semibold text-slate-200">Interactive SIEM Hunt Workspace</h4>
                      <p className="text-xs text-slate-400 mt-0.5">Test real SPL queries against simulated telemetry matching your custom parameters.</p>
                    </div>
                    <SplunkConsole params={params} />
                  </div>

                </div>
              )}

              {/* TAB 2: LAB SETUP DOCUMENT */}
              {activeTab === 'lab_setup' && (
                <div className="flex flex-col gap-4 rounded-xl border border-slate-900 bg-slate-900/10 p-5">
                  <div className="flex items-center justify-between border-b border-slate-900 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-300">Deliverable 1: Lab Architecture & Forwarder Setup</h3>
                      <p className="text-[11px] text-slate-500 font-sans mt-0.5">Detailed guide of topology settings, logs forwarding, and configuration files.</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => handleCopyToClipboard(setupMarkdown, 'setup')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        {copiedStatus['setup'] ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedStatus['setup'] ? 'Copied!' : 'Copy Code'}
                      </button>
                      <button
                        onClick={() => handleDownloadFile(setupMarkdown, '1_LAB_ARCHITECTURE_SETUP.md')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download .md
                      </button>
                    </div>
                  </div>

                  <div className="prose prose-invert max-w-none text-xs text-slate-300 leading-relaxed max-h-[600px] overflow-y-auto rounded-lg bg-slate-950 p-6 border border-slate-900 font-mono whitespace-pre-wrap select-all">
                    {setupMarkdown}
                  </div>
                </div>
              )}

              {/* TAB 3: SIEM DETECTION RULE EXPORT */}
              {activeTab === 'detection_rule' && (
                <div className="flex flex-col gap-4 rounded-xl border border-slate-900 bg-slate-900/10 p-5">
                  <div className="flex items-center justify-between border-b border-slate-900 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-300">Deliverable 2: SIEM Correlation Rule Export (JSON)</h3>
                      <p className="text-[11px] text-slate-500 font-sans mt-0.5">Correlation logic exported in JSON format for production deployment.</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => handleCopyToClipboard(ruleJson, 'rule')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        {copiedStatus['rule'] ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedStatus['rule'] ? 'Copied!' : 'Copy JSON'}
                      </button>
                      <button
                        onClick={() => handleDownloadFile(ruleJson, '2_SIEM_DETECTION_RULE.json')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download .json
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-2">
                    <div className="bg-slate-950 rounded border border-slate-900 p-3 flex flex-col">
                      <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Correlation Trigger</span>
                      <span className="text-slate-200 text-xs font-semibold mt-1 font-mono">Event 4625 {`>=`} {params.ruleThreshold} tries</span>
                      <span className="text-[10px] text-slate-400 mt-1">Triggers on multiple sequential failed login codes.</span>
                    </div>
                    <div className="bg-slate-950 rounded border border-slate-900 p-3 flex flex-col">
                      <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Breach Sequence</span>
                      <span className="text-slate-200 text-xs font-semibold mt-1 font-mono">Event 4624 (SUCCESS)</span>
                      <span className="text-[10px] text-slate-400 mt-1">Tracks successful login from the same IP within window.</span>
                    </div>
                    <div className="bg-slate-950 rounded border border-slate-900 p-3 flex flex-col">
                      <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Correlation Window</span>
                      <span className="text-slate-200 text-xs font-semibold mt-1 font-mono">{params.timeWindowMinutes} Minutes max</span>
                      <span className="text-[10px] text-slate-400 mt-1">Calculates seconds elapsed between initial probe & login.</span>
                    </div>
                  </div>

                  <div className="max-h-[500px] overflow-y-auto rounded-lg bg-slate-950 p-6 border border-slate-900 font-mono text-xs text-emerald-400 leading-relaxed whitespace-pre-wrap select-all">
                    {ruleJson}
                  </div>
                </div>
              )}

              {/* TAB 4: THREAT HUNTING QUERY LOG */}
              {activeTab === 'threat_hunt' && (
                <div className="flex flex-col gap-4 rounded-xl border border-slate-900 bg-slate-900/10 p-5">
                  <div className="flex items-center justify-between border-b border-slate-900 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-300">Deliverable 3: Threat Hunting Query Catalog</h3>
                      <p className="text-[11px] text-slate-500 font-sans mt-0.5">Pre-defined SPL search scripts to audit Active Directory exposures and process executions.</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => handleCopyToClipboard(huntMarkdown, 'hunt')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        {copiedStatus['hunt'] ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedStatus['hunt'] ? 'Copied!' : 'Copy Code'}
                      </button>
                      <button
                        onClick={() => handleDownloadFile(huntMarkdown, '3_THREAT_HUNT_QUERY_LOG.md')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download .md
                      </button>
                    </div>
                  </div>

                  <div className="max-h-[600px] overflow-y-auto rounded-lg bg-slate-950 p-6 border border-slate-900 font-mono text-xs text-slate-300 leading-relaxed whitespace-pre-wrap select-all">
                    {huntMarkdown}
                  </div>
                </div>
              )}

              {/* TAB 5: INCIDENT RESPONSE REPORT */}
              {activeTab === 'ir_report' && (
                <div className="flex flex-col gap-4 rounded-xl border border-slate-900 bg-slate-900/10 p-5">
                  <div className="flex items-center justify-between border-b border-slate-900 pb-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-300">Deliverable 4: Incident Response Command Report</h3>
                      <p className="text-[11px] text-slate-500 font-sans mt-0.5">NIST SP 800-61 r2 compliant executive incident summary, timeline, and mitigation roadmap.</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => handleCopyToClipboard(irReportMarkdown, 'ir')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        {copiedStatus['ir'] ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedStatus['ir'] ? 'Copied!' : 'Copy Report'}
                      </button>
                      <button
                        onClick={() => handleDownloadFile(irReportMarkdown, '4_INCIDENT_RESPONSE_REPORT.md')}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-xs font-bold text-slate-300 border border-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download .md
                      </button>
                    </div>
                  </div>

                  <div className="max-h-[600px] overflow-y-auto rounded-lg bg-slate-950 p-6 border border-slate-900 font-mono text-xs text-slate-300 leading-relaxed whitespace-pre-wrap select-all">
                    {irReportMarkdown}
                  </div>
                </div>
              )}

            </div>
          </section>

        </div>
      </main>

      {/* Humble Footer containing portfolio specifications */}
      <footer className="mt-16 border-t border-slate-900 bg-slate-950 py-8 px-6 text-center text-xs text-slate-500 font-mono">
        <div className="mx-auto max-w-7xl flex flex-col md:flex-row justify-between items-center gap-4">
          <div>
            SOC Incident Lab | RDP Threat Hunt Suite
          </div>
          <div className="flex gap-4">
            <span>M.Sc. Cyber Security Portfolio Deliverable</span>
            <span>•</span>
            <span>Interactive SIEM Correlation</span>
          </div>
        </div>
      </footer>

    </div>
  );
}

