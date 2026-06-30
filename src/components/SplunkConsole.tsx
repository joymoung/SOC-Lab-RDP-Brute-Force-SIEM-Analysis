import { useState, useEffect } from 'react';
import { Search, Terminal, Database, HelpCircle, ChevronDown, ChevronRight, Play, RefreshCw, Clock } from 'lucide-react';
import { LabParameters, SecurityLogEvent, SplunkQuery } from '../types';
import { generateMockLogs, searchMockLogs } from '../mockLogs';

interface SplunkConsoleProps {
  params: LabParameters;
}

export default function SplunkConsole({ params }: SplunkConsoleProps) {
  const [queryText, setQueryText] = useState('index=security');
  const [selectedTimeRange, setSelectedTimeRange] = useState('Last 15 minutes');
  const [isSearching, setIsSearching] = useState(false);
  const [allLogs, setAllLogs] = useState<SecurityLogEvent[]>([]);
  const [searchResults, setSearchResults] = useState<SecurityLogEvent[]>([]);
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  // Pre-loaded hunt queries
  const huntQueries: SplunkQuery[] = [
    {
      id: 'q1',
      name: '1. RDP Logon Failures (ID: 4625)',
      description: 'Find active RDP brute force attempts (Logon Type 10) on Windows machines.',
      query: `index=security EventCode=4625 Logon_Type=10\n| stats count by IpAddress, TargetUserName, WorkstationName`,
      explanation: 'Filters for Event ID 4625 (logon failure) with logon type 10 (Remote Desktop), grouping by source IP and targeted username.',
      expectedResultDesc: `Shows multiple failed logins from the attacker IP (${params.attackerIp}) trying to access account "${params.targetUser}".`
    },
    {
      id: 'q2',
      name: '2. Correlation: Brute Force with Success',
      description: 'Identify successful logins immediately following failed logins within a time window.',
      query: `index=security (EventCode=4625 OR EventCode=4624) Logon_Type=10\n| stats count(eval(EventCode=4625)) as failures, count(eval(EventCode=4624)) as successes by IpAddress, TargetUserName\n| where failures >= ${params.ruleThreshold} AND successes > 0`,
      explanation: `Correlates failures and successes from the same IP targeting the same account. Crucial for pinpointing successful authentication breaks.`,
      expectedResultDesc: `Exposes ${params.attackerIp} which failed logon ${params.failedAttemptsCount} times and then succeeded as "${params.targetUser}".`
    },
    {
      id: 'q3',
      name: '3. Post-Breach Process Execution (Sysmon ID 1)',
      description: 'Identify commands executed by the compromised user account.',
      query: `index=security EventCode=4688 OR (EventCode=1 User="*\\\\${params.targetUser}")\n| table _time, host, User, Image, CommandLine`,
      explanation: 'Searches process creation logs (Security 4688 or Sysmon 1) specifically initiated by the compromised account post-breach.',
      expectedResultDesc: `Exposes discovery commands (whoami, net, nltest, arp) executed within seconds of the breach.`
    }
  ];

  // Re-generate logs if parameters change
  useEffect(() => {
    const logs = generateMockLogs(params);
    setAllLogs(logs);
    setSearchResults(logs); // Initially show all logs
  }, [params]);

  const handleRunSearch = (customQuery = queryText) => {
    setIsSearching(true);
    setTimeout(() => {
      const results = searchMockLogs(allLogs, customQuery);
      setSearchResults(results);
      setIsSearching(false);
    }, 400);
  };

  const loadQuery = (q: SplunkQuery) => {
    setQueryText(q.query);
    handleRunSearch(q.query);
  };

  const toggleExpandEvent = (id: string) => {
    if (expandedEventId === id) {
      setExpandedEventId(null);
    } else {
      setExpandedEventId(id);
    }
  };

  return (
    <div className="flex flex-col gap-5 rounded-xl border border-slate-800 bg-slate-900/40 p-5 font-sans">
      {/* Search Bar Block */}
      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 shadow-lg">
        <div className="flex items-center gap-2 pb-1 border-b border-slate-900">
          <Terminal className="h-4 w-4 text-emerald-400" />
          <span className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">Splunk Enterprise Core Console</span>
          <span className="ml-auto text-[10px] text-slate-500 font-mono">App: Search & Reporting</span>
        </div>

        {/* Input & Search Button */}
        <div className="flex flex-col md:flex-row gap-2">
          <div className="relative flex-grow">
            <span className="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500">
              <Search className="h-4 w-4" />
            </span>
            <textarea
              className="w-full rounded-md border border-slate-800 bg-slate-900/90 py-2.5 pl-10 pr-4 font-mono text-[13px] text-slate-200 placeholder-slate-600 focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500 min-h-[56px] leading-relaxed resize-y"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              placeholder="Enter search query, e.g. index=security EventCode=4625"
            />
          </div>

          <div className="flex flex-row md:flex-col gap-2 shrink-0 justify-between md:justify-start">
            {/* Time range selector */}
            <div className="relative">
              <button 
                type="button"
                className="flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                <Clock className="h-3.5 w-3.5 text-slate-400" />
                {selectedTimeRange}
                <ChevronDown className="h-3 w-3 text-slate-400" />
              </button>
            </div>

            {/* Run Button */}
            <button
              onClick={() => handleRunSearch()}
              disabled={isSearching}
              className="flex items-center justify-center gap-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs px-4 py-2 shadow-md transition duration-150 disabled:opacity-50"
            >
              {isSearching ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Search
            </button>
          </div>
        </div>

        {/* Query Builder Quick Assist */}
        <div className="flex flex-col gap-2 mt-1">
          <div className="flex items-center gap-1 text-[11px] font-semibold text-slate-400">
            <HelpCircle className="h-3 w-3 text-emerald-500" />
            <span>Threat Hunt Presets (Click to Load & Run):</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {huntQueries.map(q => (
              <button
                key={q.id}
                onClick={() => loadQuery(q)}
                className="group flex flex-col text-left p-2 rounded border border-slate-900 bg-slate-900/30 hover:bg-slate-800/40 hover:border-emerald-500/30 transition-all text-xs"
              >
                <span className="font-semibold text-slate-300 group-hover:text-emerald-400 font-display truncate">{q.name}</span>
                <span className="text-[10px] text-slate-500 mt-0.5 line-clamp-1">{q.description}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Results Block */}
      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 shadow-lg min-h-[300px]">
        {/* Results Header */}
        <div className="flex items-center justify-between border-b border-slate-900 pb-3">
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 text-emerald-500" />
            <h4 className="text-sm font-semibold text-slate-200">Search Results</h4>
            {isSearching ? (
              <span className="text-xs text-slate-500 font-mono animate-pulse">Executing job...</span>
            ) : (
              <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-xs text-emerald-400 border border-slate-800/60">
                {searchResults.length} events matched
              </span>
            )}
          </div>
          <div className="text-[10px] text-slate-500 font-sans">
            Job completed in {isSearching ? '...' : '0.08'} seconds
          </div>
        </div>

        {/* Interactive Results Table */}
        <div className="overflow-x-auto rounded border border-slate-900 bg-slate-950/80">
          <table className="w-full text-left font-mono text-xs text-slate-300 border-collapse">
            <thead>
              <tr className="bg-slate-900/60 text-slate-400 uppercase tracking-wider text-[10px] border-b border-slate-900">
                <th className="py-2.5 px-3 w-8"></th>
                <th className="py-2.5 px-3 w-40">Timestamp</th>
                <th className="py-2.5 px-3 w-20">Event ID</th>
                <th className="py-2.5 px-3 w-28">Event Status</th>
                <th className="py-2.5 px-3 w-32">Source IP</th>
                <th className="py-2.5 px-3 w-32">Target User</th>
                <th className="py-2.5 px-3">Message Snippet</th>
              </tr>
            </thead>
            <tbody>
              {searchResults.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500 font-sans">
                    No matching events found. Try clicking a "Threat Hunt Preset" above or query "index=security"
                  </td>
                </tr>
              ) : (
                searchResults.map((evt) => {
                  const isExpanded = expandedEventId === evt.id;
                  return (
                    <table-row key={evt.id} className="contents">
                      <tr 
                        onClick={() => toggleExpandEvent(evt.id)}
                        className={`cursor-pointer border-b border-slate-900/50 hover:bg-slate-900/40 transition-colors ${
                          evt.eventId === 4624 && evt.sourceIp === params.attackerIp 
                            ? 'bg-red-950/10 hover:bg-red-950/20' 
                            : evt.eventId === 4625 
                            ? 'bg-slate-950 hover:bg-slate-900/25'
                            : ''
                        }`}
                      >
                        <td className="py-2.5 px-3 text-center text-slate-500">
                          {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </td>
                        <td className="py-2.5 px-3 text-slate-400 font-semibold">{evt.timestamp}</td>
                        <td className="py-2.5 px-3">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                            evt.eventId === 4624 
                              ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-900' 
                              : evt.eventId === 4625 
                              ? 'bg-red-950/60 text-red-400 border border-red-900' 
                              : 'bg-slate-800 text-slate-300'
                          }`}>
                            {evt.eventId}
                          </span>
                        </td>
                        <td className="py-2.5 px-3">
                          <span className={`font-bold ${evt.status === 'SUCCESS' ? 'text-emerald-500' : 'text-red-500'}`}>
                            {evt.status}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-semibold text-slate-200">{evt.sourceIp}</td>
                        <td className="py-2.5 px-3 text-indigo-300 font-semibold">{evt.targetUser}</td>
                        <td className="py-2.5 px-3 text-slate-400 truncate max-w-[200px] md:max-w-xs lg:max-w-sm">
                          {evt.description}
                        </td>
                      </tr>

                      {/* Expanded View */}
                      {isExpanded && (
                        <tr>
                          <td colSpan={7} className="p-4 bg-slate-900/50 border-b border-slate-900 font-mono text-[11px] leading-relaxed text-slate-300">
                            <div className="flex flex-col gap-2 rounded border border-slate-800 bg-slate-950 p-3">
                              <div className="flex items-center justify-between text-slate-400 text-[10px] uppercase font-bold tracking-wider border-b border-slate-900 pb-1.5">
                                <span>Security Event Detail Block</span>
                                <span className="text-emerald-500">host={params.victimHostname}</span>
                              </div>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1.5 text-slate-300">
                                <div><span className="text-slate-500 font-sans font-bold">Event ID:</span> {evt.eventId} (Microsoft Security Audit)</div>
                                <div><span className="text-slate-500 font-sans font-bold">Logon Type:</span> {evt.logonType} ({evt.logonType === 10 ? 'RemoteInteractive / RDP' : evt.logonType === 3 ? 'Network' : 'Service/System'})</div>
                                <div><span className="text-slate-500 font-sans font-bold">Source Workstation:</span> {evt.workstation}</div>
                                <div><span className="text-slate-500 font-sans font-bold">Account Logged:</span> {evt.targetUser}</div>
                              </div>
                              <div className="mt-2 text-slate-400 bg-slate-900/90 p-2.5 rounded border border-slate-900 font-mono text-[11px] whitespace-pre-wrap break-all">
                                {evt.description}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </table-row>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
