/**
 * Well-known MITRE ATT&CK Enterprise tactics and techniques. Names follow the ATT&CK naming used in CS0-003 study
 * material. An earlier session recorded that ATT&CK v20 renamed TA0005 ("Stealth"), added TA0112 ("Defense Impairment")
 * and replaced T1070.001 with T1685.005; the December 2026 audit could not confirm this, so TA0005 keeps its CS0-003 name,
 * TA0112 is not listed, and T1685.005 is an internal context id that no task asks about. All four items are on the
 * "to verify" list in docs/pbq-content-review.md.
 */
export interface Tactic { id: string; name: string }
export interface Technique { id: string; name: string; tactics: string[] }

/** Enterprise tactic order. */
export const TACTICS: readonly Tactic[] = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' },
];

export const TECHNIQUES: readonly Technique[] = [
  { id: 'T1595', name: 'Active Scanning', tactics: ['TA0043'] },
  { id: 'T1566.001', name: 'Phishing: Spearphishing Attachment', tactics: ['TA0001'] },
  { id: 'T1566.002', name: 'Phishing: Spearphishing Link', tactics: ['TA0001'] },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactics: ['TA0001'] },
  { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', tactics: ['TA0002'] },
  { id: 'T1204.002', name: 'User Execution: Malicious File', tactics: ['TA0002'] },
  { id: 'T1053.005', name: 'Scheduled Task/Job: Scheduled Task', tactics: ['TA0002', 'TA0003', 'TA0004'] },
  { id: 'T1543.003', name: 'Create or Modify System Process: Windows Service', tactics: ['TA0003', 'TA0004'] },
  { id: 'T1547.001', name: 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', tactics: ['TA0003', 'TA0004'] },
  { id: 'T1136', name: 'Create Account', tactics: ['TA0003'] },
  // Unverified id (see the header); context only, never shown as an answer or a choice.
  { id: 'T1685.005', name: 'Clear Windows Event Logs (id unverified)', tactics: ['TA0005'] },
  { id: 'T1027', name: 'Obfuscated Files or Information', tactics: ['TA0005'] },
  { id: 'T1110.001', name: 'Brute Force: Password Guessing', tactics: ['TA0006'] },
  { id: 'T1110.003', name: 'Brute Force: Password Spraying', tactics: ['TA0006'] },
  { id: 'T1003.001', name: 'OS Credential Dumping: LSASS Memory', tactics: ['TA0006'] },
  { id: 'T1046', name: 'Network Service Discovery', tactics: ['TA0007'] },
  { id: 'T1021.001', name: 'Remote Services: Remote Desktop Protocol', tactics: ['TA0008'] },
  { id: 'T1021.002', name: 'Remote Services: SMB/Windows Admin Shares', tactics: ['TA0008'] },
  { id: 'T1071.001', name: 'Application Layer Protocol: Web Protocols', tactics: ['TA0011'] },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactics: ['TA0011'] },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactics: ['TA0010'] },
  { id: 'T1567', name: 'Exfiltration Over Web Service', tactics: ['TA0010'] },
  { id: 'T1486', name: 'Data Encrypted for Impact', tactics: ['TA0040'] },
];

export const tacticName = (id: string) => TACTICS.find((t) => t.id === id)?.name ?? id;
export const technique = (id: string) => {
  const t = TECHNIQUES.find((x) => x.id === id);
  if (!t) throw new Error(`unknown technique ${id}`);
  return t;
};
export const tacticIndex = (id: string) => TACTICS.findIndex((t) => t.id === id);

export const KILL_CHAIN = ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Installation', 'Command and control', 'Actions on objectives'] as const;
export const DIAMOND = ['Adversary', 'Capability', 'Infrastructure', 'Victim'] as const;
