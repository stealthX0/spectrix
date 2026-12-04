/**
 * Control classification and risk-response rules (CS0-003 objective 2.5), used by the vuln-controls template. Every
 * control in the pool has one unambiguous function and/or one unambiguous type under these rules; a control whose
 * classification depends on interpretation is left out of that dimension (`fn` or `type` undefined). Documented in
 * docs/pbq-guide.md; the operational class for training is checked in the ledger in docs/pbq-content.md.
 */
export const CONTROL_RULES = [
  { id: 'CT-1', text: 'Classify a control by the role it plays in this scenario. A control that stands in for a required control that cannot be applied yet is compensating, even if it also blocks or detects.' },
  { id: 'CT-2', text: 'Preventative controls stop an event before it happens; detective controls identify or alert on it while or after it happens; corrective controls repair or restore after it happened.' },
  { id: 'CT-3', text: 'Managerial controls are policies, plans and risk decisions; operational controls are carried out by people as routine work; technical controls are enforced by hardware or software.' },
  { id: 'RR-1', text: 'Accept: the risk owner documents a decision to live with the risk. Transfer: another party (insurer, provider) bears the loss. Avoid: stop the activity that creates the risk. Mitigate: add or improve controls to reduce likelihood or impact.' },
  { id: 'RR-2', text: 'Closing or ignoring a finding without a documented, approved decision is not risk acceptance; it is not a valid risk response.' },
  { id: 'RR-3', text: 'An acceptance counts only while its exception record is approved and unexpired. An acceptance that cites a rejected, pending or expired exception, or none, is not a valid risk response (RR-2).' },
] as const;

export type ControlFunction = 'preventative' | 'detective' | 'corrective' | 'compensating';
export type ControlType = 'managerial' | 'operational' | 'technical';
export interface ControlDef { key: string; text: string; fn?: ControlFunction; type?: ControlType }

/** Pool: wording is the rule table's key, so a solver reading the exhibit text can look a control up. */
export const CONTROLS: readonly ControlDef[] = [
  { key: 'mfa', text: 'MFA required for every VPN sign-in', fn: 'preventative', type: 'technical' },
  { key: 'lockout', text: 'Accounts lock after five failed sign-ins', fn: 'preventative', type: 'technical' },
  { key: 'dlp', text: 'DLP blocks uploads that contain card numbers', fn: 'preventative', type: 'technical' },
  { key: 'training', text: 'Quarterly phishing awareness training for all staff', type: 'operational' },
  { key: 'siem', text: 'SIEM alert on ten failed sign-ins within five minutes', fn: 'detective', type: 'technical' },
  { key: 'fim', text: 'File integrity monitoring on the web servers', fn: 'detective', type: 'technical' },
  { key: 'ids', text: 'IDS alerts on known exploit signatures', fn: 'detective', type: 'technical' },
  { key: 'logreview', text: 'SOC analysts review VPN logs every morning', fn: 'detective', type: 'operational' },
  { key: 'edr', text: 'EDR alert when one process encrypts many files quickly', fn: 'detective', type: 'technical' },
  { key: 'restore', text: 'Encrypted servers restored from offline backups', fn: 'corrective' },
  { key: 'reimage', text: 'Infected laptops reimaged from the gold image', fn: 'corrective' },
  { key: 'waf', text: 'WAF rule blocks the exploit until the legacy app can be patched', fn: 'compensating', type: 'technical' },
  { key: 'vlan', text: 'Unpatchable legacy server moved to an isolated VLAN', fn: 'compensating', type: 'technical' },
  { key: 'pwpolicy', text: 'Password policy approved by senior management', type: 'managerial' },
  { key: 'vendorrisk', text: 'Annual risk assessment of third-party vendors', type: 'managerial' },
  { key: 'aup', text: 'Acceptable use policy signed by every employee', type: 'managerial' },
];

/**
 * Which detective controls would have noticed each incident kind (used by the detection-gap task). A detective control
 * only closes a "not noticed" gap if it watches the activity that went unnoticed: a failed-sign-in alert does not see a
 * web-plugin exploit, and file integrity monitoring on web servers does not see VPN password guessing.
 */
export const GAP_DETECTORS: Record<'vpn' | 'web' | 'ransom', readonly string[]> = {
  vpn: ['siem', 'logreview'],
  web: ['fim', 'ids'],
  ransom: ['edr'],
};

export const controlByText = (text: string): ControlDef | undefined => CONTROLS.find((c) => c.text === text);

export type RiskResponse = 'accept' | 'transfer' | 'avoid' | 'mitigate' | 'none';
export const RISK_LABEL: Record<RiskResponse, string> = { accept: 'Accept', transfer: 'Transfer', avoid: 'Avoid', mitigate: 'Mitigate', none: 'Not a valid risk response' };

/** Risk-register decisions; each reads as exactly one response under RR-1 / RR-2. */
export const DECISIONS: readonly { key: string; text: string; resp: RiskResponse }[] = [
  { key: 'accept-kiosk', text: 'Kiosk OS flaw: kiosk retires next month; owner signed a 30-day exception', resp: 'accept' },
  { key: 'accept-lab', text: 'Lab printer weak cipher: owner documented acceptance; review in 6 months', resp: 'accept' },
  { key: 'transfer-ins', text: 'Payment fraud losses: cyber insurance policy now covers losses above the deductible', resp: 'transfer' },
  { key: 'transfer-saas', text: 'Payroll hosting: moved to a provider that contractually bears breach costs', resp: 'transfer' },
  { key: 'avoid-ftp', text: 'Legacy FTP upload service: business agreed to shut the service down', resp: 'avoid' },
  { key: 'avoid-usb', text: 'Field-office USB data collection: process discontinued entirely', resp: 'avoid' },
  { key: 'mitigate-mfa', text: 'Webmail password attacks: MFA rolled out to all mailboxes', resp: 'mitigate' },
  { key: 'mitigate-patch', text: 'VPN appliance flaw: vendor patch installed and verified by rescan', resp: 'mitigate' },
  { key: 'none-closed', text: 'Intranet XSS finding: ticket closed as "won’t fix" with no owner sign-off', resp: 'none' },
  { key: 'none-ignored', text: 'Backup server TLS finding: left out of the report with no recorded decision', resp: 'none' },
  { key: 'none-silent', text: 'HR portal outdated library: marked resolved without a fix or an exception', resp: 'none' },
];
export const decisionByText = (text: string) => DECISIONS.find((d) => d.text === text);
