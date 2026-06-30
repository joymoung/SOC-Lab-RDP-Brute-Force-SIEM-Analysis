import { useState, useEffect } from 'react';
import { Server, Laptop, Shield, ShieldAlert, Database, ArrowRight } from 'lucide-react';

interface NetworkTopologyProps {
  attackerIp: string;
  victimIp: string;
  victimHostname: string;
  siemIp: string;
  isSimulating: boolean;
  simulationPhase: 'idle' | 'failed_attempts' | 'breach' | 'post_recon' | 'contained';
  targetUser: string;
}

export default function NetworkTopology({
  attackerIp,
  victimIp,
  victimHostname,
  siemIp,
  isSimulating,
  simulationPhase,
  targetUser,
}: NetworkTopologyProps) {
  const [pulseCount, setPulseCount] = useState(0);

  useEffect(() => {
    if (isSimulating) {
      const interval = setInterval(() => {
        setPulseCount(p => (p + 1) % 4);
      }, 800);
      return () => clearInterval(interval);
    } else {
      setPulseCount(0);
    }
  }, [isSimulating]);

  return (
    <div className="relative w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950 p-6 shadow-inner">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h3 className="font-display text-base font-semibold text-slate-200">Interactive Lab Network Topology</h3>
          <p className="text-xs text-slate-400 font-sans mt-0.5">Visually tracking packets and telemetry flow during the RDP breach.</p>
        </div>
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-xs text-slate-400">
            <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse"></span>
            Agent Active
          </span>
          <span className="flex items-center gap-1.5 text-xs text-slate-400">
            <span className={`h-2 w-2 rounded-full ${simulationPhase === 'contained' ? 'bg-amber-500' : isSimulating ? 'bg-red-500 animate-ping' : 'bg-slate-600'}`}></span>
            {simulationPhase === 'idle' && 'Idle'}
            {simulationPhase === 'failed_attempts' && 'Brute Force Fuzzing...'}
            {simulationPhase === 'breach' && 'BREACH DETECTED'}
            {simulationPhase === 'post_recon' && 'Active Exploitation'}
            {simulationPhase === 'contained' && 'Host Isolated'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-center text-center relative py-4">
        {/* Attacker Node */}
        <div className={`flex flex-col items-center p-4 rounded-lg border transition-all duration-300 ${
          simulationPhase === 'failed_attempts' || simulationPhase === 'breach' || simulationPhase === 'post_recon'
            ? 'bg-red-950/20 border-red-500/50 shadow-[0_0_15px_rgba(239,68,68,0.1)]'
            : 'bg-slate-900/50 border-slate-800'
        }`}>
          <div className="relative p-3 rounded-full bg-slate-800 text-slate-300 mb-2">
            <Laptop className={`h-6 w-6 ${simulationPhase === 'failed_attempts' ? 'text-red-500 animate-bounce' : 'text-slate-400'}`} />
            <span className="absolute -top-1 -right-1 px-1 py-0.2 bg-red-600 text-[9px] rounded font-bold text-white uppercase tracking-wider font-mono">Kali</span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 font-bold">Attacker Host</div>
          <div className="font-mono text-[10px] text-slate-500 mt-1">{attackerIp}</div>
          <div className="text-[10px] text-red-400 mt-1 font-sans bg-red-950/40 px-1.5 py-0.5 rounded border border-red-900/40">
            {simulationPhase === 'failed_attempts' && 'Hydra Active'}
            {simulationPhase === 'breach' && 'Success Auth'}
            {simulationPhase === 'post_recon' && 'Interactive Cmd'}
            {simulationPhase === 'idle' && 'Offensive IP'}
            {simulationPhase === 'contained' && 'Blocked at FW'}
          </div>
        </div>

        {/* Network Gateway / Firewall */}
        <div className={`flex flex-col items-center p-4 rounded-lg border transition-all duration-300 ${
          simulationPhase === 'contained'
            ? 'bg-amber-950/20 border-amber-500/50'
            : 'bg-slate-900/50 border-slate-800'
        }`}>
          <div className="p-3 rounded-full bg-slate-800 text-slate-300 mb-2 relative">
            {simulationPhase === 'contained' ? (
              <ShieldAlert className="h-6 w-6 text-amber-500" />
            ) : (
              <Shield className="h-6 w-6 text-slate-400" />
            )}
            <span className="absolute -top-1 -right-1 px-1 py-0.2 bg-slate-700 text-[9px] rounded font-mono text-slate-300">FW</span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 font-bold">Gateway Router</div>
          <div className="font-mono text-[10px] text-slate-500 mt-1">10.0.0.1 (NAT)</div>
          <div className="text-[10px] text-slate-400 mt-1 font-sans bg-slate-950 px-1.5 py-0.5 rounded">
            {simulationPhase === 'contained' ? (
              <span className="text-amber-500 font-bold">IP Dropped</span>
            ) : (
              'Port Forward 3389'
            )}
          </div>
        </div>

        {/* Windows Domain Controller */}
        <div className={`flex flex-col items-center p-4 rounded-lg border transition-all duration-300 ${
          simulationPhase === 'breach' || simulationPhase === 'post_recon'
            ? 'bg-red-950/30 border-red-500 shadow-[0_0_20px_rgba(239,68,68,0.2)]'
            : simulationPhase === 'contained'
            ? 'bg-slate-950 border-amber-600/60 opacity-80'
            : 'bg-slate-900/50 border-slate-800'
        }`}>
          <div className="relative p-3 rounded-full bg-slate-800 text-slate-300 mb-2">
            <Server className={`h-6 w-6 ${simulationPhase === 'breach' ? 'text-red-500 animate-pulse' : 'text-slate-400'}`} />
            <span className="absolute -top-1 -right-1 px-1 py-0.2 bg-blue-600 text-[9px] rounded font-bold text-white uppercase tracking-wider font-mono">DC01</span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 font-bold truncate max-w-[130px]" title={victimHostname}>
            {victimHostname}
          </div>
          <div className="font-mono text-[10px] text-slate-500 mt-1">{victimIp}</div>
          <div className="text-[10px] text-slate-400 mt-1 font-sans bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">
            {simulationPhase === 'idle' && 'Forwarder Active'}
            {simulationPhase === 'failed_attempts' && 'Event 4625 Influx'}
            {simulationPhase === 'breach' && <span className="text-red-500 font-bold">4624 Compromised</span>}
            {simulationPhase === 'post_recon' && <span className="text-pink-400 font-bold">Executing Commands</span>}
            {simulationPhase === 'contained' && <span className="text-amber-500 font-bold">Isolated (EDR)</span>}
          </div>
        </div>

        {/* Splunk SIEM Ingest Server */}
        <div className={`flex flex-col items-center p-4 rounded-lg border transition-all duration-300 ${
          simulationPhase === 'breach' || simulationPhase === 'failed_attempts' || simulationPhase === 'post_recon'
            ? 'bg-emerald-950/20 border-emerald-500/50 shadow-[0_0_15px_rgba(16,185,129,0.1)]'
            : 'bg-slate-900/50 border-slate-800'
        }`}>
          <div className="relative p-3 rounded-full bg-slate-800 text-slate-300 mb-2">
            <Database className={`h-6 w-6 ${simulationPhase === 'breach' ? 'text-emerald-400' : 'text-slate-400'}`} />
            <span className="absolute -top-1 -right-1 px-1 py-0.2 bg-emerald-600 text-[9px] rounded font-bold text-white uppercase tracking-wider font-mono">Splunk</span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 font-bold">Splunk Enterprise</div>
          <div className="font-mono text-[10px] text-slate-500 mt-1">{siemIp}</div>
          <div className="text-[10px] text-emerald-400 mt-1 font-sans bg-emerald-950/40 px-1.5 py-0.5 rounded border border-emerald-900/40">
            {simulationPhase === 'idle' && 'Ingesting...'}
            {simulationPhase === 'failed_attempts' && 'Log Rate Spike'}
            {simulationPhase === 'breach' && <span className="animate-pulse font-bold text-red-500">CORRELATION ALERT</span>}
            {simulationPhase === 'post_recon' && 'Telemetry Saved'}
            {simulationPhase === 'contained' && 'Monitoring Recovery'}
          </div>
        </div>

        {/* Dynamic Connection Lines with Packets */}
        {isSimulating && (
          <div className="absolute inset-0 pointer-events-none hidden md:block">
            {/* Line 1: Attacker to Gateway */}
            <div className="absolute top-[50px] left-[15%] w-[15%] h-0.5 border-t border-dashed border-red-500/60"></div>
            {simulationPhase === 'failed_attempts' && (
              <div 
                className="absolute top-[48px] h-2.5 w-2.5 rounded-full bg-red-500 shadow-[0_0_8px_#f43f5e]"
                style={{ left: `${20 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
              ></div>
            )}
            {simulationPhase === 'breach' && (
              <div 
                className="absolute top-[48px] h-2.5 w-2.5 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]"
                style={{ left: `${20 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
              ></div>
            )}

            {/* Line 2: Gateway to Domain Controller */}
            {simulationPhase !== 'contained' ? (
              <>
                <div className="absolute top-[50px] left-[40%] w-[15%] h-0.5 border-t border-dashed border-slate-700"></div>
                {simulationPhase === 'failed_attempts' && (
                  <div 
                    className="absolute top-[48px] h-2.5 w-2.5 rounded-full bg-red-400"
                    style={{ left: `${43 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
                  ></div>
                )}
                {simulationPhase === 'breach' && (
                  <div 
                    className="absolute top-[48px] h-2.5 w-2.5 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]"
                    style={{ left: `${43 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
                  ></div>
                )}
                {simulationPhase === 'post_recon' && (
                  <div 
                    className="absolute top-[48px] h-2.5 w-2.5 rounded-full bg-purple-500 shadow-[0_0_8px_#a855f7]"
                    style={{ left: `${43 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
                  ></div>
                )}
              </>
            ) : (
              <div className="absolute top-[40px] left-[43%] text-[10px] text-red-500 font-bold bg-slate-900 border border-red-900 rounded px-1 flex items-center gap-0.5">
                X BLOCK
              </div>
            )}

            {/* Line 3: DC01 to Splunk */}
            <div className="absolute top-[50px] left-[65%] w-[15%] h-0.5 border-t border-dashed border-emerald-500/50"></div>
            {(simulationPhase === 'failed_attempts' || simulationPhase === 'breach' || simulationPhase === 'post_recon') && (
              <div 
                className={`absolute top-[48px] h-2 w-2 rounded-full ${simulationPhase === 'failed_attempts' ? 'bg-red-400' : 'bg-emerald-400'}`}
                style={{ left: `${68 + pulseCount * 3}%`, transition: 'all 0.8s ease-in-out' }}
              ></div>
            )}
          </div>
        )}
      </div>

      {/* Narrative block */}
      <div className="mt-4 border-t border-slate-900 pt-4 bg-slate-950 p-3 rounded-lg border border-slate-800 font-mono text-[11px] text-slate-300">
        <span className="text-emerald-500 font-bold">{`>>> `}</span>
        {simulationPhase === 'idle' && (
          <span>Ready. Click the "Simulate Attack" button below to initiate the cyber threat scenario.</span>
        )}
        {simulationPhase === 'failed_attempts' && (
          <span className="text-red-400">
            [ATTACKER MONITOR] Running RDP Brute Force credential audit: sending failed logon packets. Windows Security Log records Event Code 4625. Rate: 45 authentication requests/sec...
          </span>
        )}
        {simulationPhase === 'breach' && (
          <span className="text-red-500 font-bold">
            [CRITICAL] PASSWORD CRACKED! Successful login (Event ID 4624) recorded from external IP {attackerIp} using account "{targetUser}". Remote desktop session established.
          </span>
        )}
        {simulationPhase === 'post_recon' && (
          <span className="text-purple-400">
            [POST-COMPROMISE] Threat actor executing hands-on-keyboard system discovery commands (whoami, net user, nltest). Ingesting Sysmon Process Creation events into Splunk index="security"...
          </span>
        )}
        {simulationPhase === 'contained' && (
          <span className="text-emerald-400 font-semibold">
            [MITIGATION SUCCESSFUL] EDR network quarantine confirmed on {victimHostname}. IP address {attackerIp} blacklisted at edge firewall. Administrative AD session terminated and credential rotated globally. Outage mitigated.
          </span>
        )}
      </div>
    </div>
  );
}
