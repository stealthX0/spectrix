/**
 * Event IDs used by templates. Only the vetted starter set from the spec, checked against Microsoft Learn in December 2026
 * (System 7045 against secondary sources only; see the source ledger in docs/pbq-content.md).
 */
export interface EventConst { id: number; log: 'Security' | 'System' | 'PowerShell' | 'Sysmon'; name: string }

export const EVENTS: readonly EventConst[] = [
  { id: 4624, log: 'Security', name: 'An account was successfully logged on' },
  { id: 4625, log: 'Security', name: 'An account failed to log on' },
  { id: 4648, log: 'Security', name: 'A logon was attempted using explicit credentials' },
  { id: 4672, log: 'Security', name: 'Special privileges assigned to new logon' },
  { id: 4688, log: 'Security', name: 'A new process has been created' },
  { id: 4697, log: 'Security', name: 'A service was installed in the system' },
  { id: 4698, log: 'Security', name: 'A scheduled task was created' },
  { id: 4720, log: 'Security', name: 'A user account was created' },
  { id: 4732, log: 'Security', name: 'A member was added to a security-enabled local group' },
  { id: 4740, log: 'Security', name: 'A user account was locked out' },
  { id: 4768, log: 'Security', name: 'A Kerberos authentication ticket (TGT) was requested' },
  { id: 4769, log: 'Security', name: 'A Kerberos service ticket was requested' },
  { id: 4776, log: 'Security', name: 'The computer attempted to validate the credentials for an account' },
  { id: 1102, log: 'Security', name: 'The audit log was cleared' },
  { id: 7045, log: 'System', name: 'A service was installed in the system' },
  { id: 7036, log: 'System', name: 'A service entered the running or stopped state' },
  { id: 4104, log: 'PowerShell', name: 'Script block logging' },
  { id: 1, log: 'Sysmon', name: 'Process creation' },
  { id: 3, log: 'Sysmon', name: 'Network connection' },
  { id: 11, log: 'Sysmon', name: 'File created' },
  { id: 13, log: 'Sysmon', name: 'Registry value set' },
  { id: 22, log: 'Sysmon', name: 'DNS query' },
];

export const LOGON_TYPES: Readonly<Record<number, string>> = { 2: 'Interactive', 3: 'Network', 10: 'RemoteInteractive' };

export const eventName = (log: EventConst['log'], id: number): string => {
  const e = EVENTS.find((x) => x.log === log && x.id === id);
  if (!e) throw new Error(`unknown event ${log}/${id}`);
  return e.name;
};
