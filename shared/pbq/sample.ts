/** The hand-made L1 sample PBQ ("Try a sample"). Static data, validated by the same checks as generated PBQs. */
import type { GeneratedPbq } from './types';

export const SAMPLE_ID = 'sample';
export const SAMPLE_VERSION = 1;
export const SAMPLE_CODE = `${SAMPLE_ID}@${SAMPLE_VERSION}/0/1`;

const LOG = [
  'Mar 11 08:58:02 web-01 sshd[2211]: Accepted publickey for deploy from 10.20.30.15 port 51022 ssh2',
  'Mar 11 09:14:31 web-01 sshd[2390]: Failed password for root from 203.0.113.45 port 40112 ssh2',
  'Mar 11 09:14:33 web-01 sshd[2390]: Failed password for root from 203.0.113.45 port 40112 ssh2',
  'Mar 11 09:14:36 web-01 sshd[2391]: Failed password for admin from 203.0.113.45 port 40118 ssh2',
  'Mar 11 09:14:38 web-01 sshd[2391]: Failed password for admin from 203.0.113.45 port 40118 ssh2',
  'Mar 11 09:14:41 web-01 sshd[2392]: Failed password for ops from 203.0.113.45 port 40124 ssh2',
  'Mar 11 09:14:44 web-01 sshd[2392]: Failed password for ops from 203.0.113.45 port 40124 ssh2',
  'Mar 11 09:14:47 web-01 sshd[2393]: Accepted password for ops from 203.0.113.45 port 40130 ssh2',
  'Mar 11 09:15:02 web-01 sudo:      ops : TTY=pts/1 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow',
  'Mar 11 09:21:10 web-01 sshd[2410]: Failed password for jonas.keller from 10.20.30.41 port 52210 ssh2',
  'Mar 11 09:21:16 web-01 sshd[2410]: Accepted password for jonas.keller from 10.20.30.41 port 52210 ssh2',
];

export const SAMPLE_PBQ: GeneratedPbq = {
  code: SAMPLE_CODE, templateIds: [SAMPLE_ID], seed: 0, level: 1, sample: true,
  title: 'Sample: SSH logins on a web server',
  intro: 'A monitoring alert fired for repeated SSH failures on the Linux web server web-01. Review the authentication log and answer the tasks.',
  context: 'Arcadia Software runs its customer portal on web-01.',
  variant: 'sample',
  artifacts: [{ id: 'A', kind: 'log', title: '/var/log/auth.log on web-01 (times UTC)', source: 'Linux auth.log', lines: LOG }],
  tasks: [
    {
      id: 't1', type: 'single', prompt: 'Using Exhibit A, which source IP address is responsible for the attack on web-01?', exhibitRefs: ['A'], points: 1,
      topic: 'siem', domain: 'Security Operations', concept: 'brute-force-success',
      options: [{ id: 'ip-ext', text: '203.0.113.45' }, { id: 'ip-dep', text: '10.20.30.15' }, { id: 'ip-usr', text: '10.20.30.41' }, { id: 'ip-srv', text: '10.20.30.1' }],
      key: { ids: ['ip-ext'] },
      explanations: {
        'ip-ext': 'Correct: six failed passwords across root, admin and ops in about 16 seconds, then a success, all from this external address.',
        'ip-dep': 'This internal address logged in once with a public key for the deploy account, a normal automated deployment.',
        'ip-usr': 'One mistyped password followed by a success for the same named user is ordinary user behaviour, a false positive.',
        'ip-srv': 'This address never appears in the log, so nothing ties it to the activity on web-01.',
      },
      reason: 'The external address 203.0.113.45 produced rapid failed passwords against several accounts and then logged in. That pattern of many failures followed by a success from one source is a password-guessing attack.',
      takeaway: 'Group failures by source IP, then look for a success from the same source.',
      hints: ['Count the failed passwords for each source address in Exhibit A.', 'Which source tried several different accounts within seconds?'],
      evidenceRefs: [{ artifactId: 'A', lines: [2, 3, 4, 5, 6, 7, 8] }],
    },
    {
      id: 't2', type: 'single', prompt: 'Which account in Exhibit A did the attacker successfully log in with?', exhibitRefs: ['A'], points: 1,
      topic: 'siem', domain: 'Security Operations', concept: 'brute-force-success',
      options: [{ id: 'u-ops', text: 'ops' }, { id: 'u-root', text: 'root' }, { id: 'u-deploy', text: 'deploy' }, { id: 'u-jk', text: 'jonas.keller' }],
      key: { ids: ['u-ops'] },
      explanations: {
        'u-ops': 'Correct: line 8 shows "Accepted password for ops" from the attacking address 203.0.113.45.',
        'u-root': 'root was targeted twice but both attempts failed; no success for root appears.',
        'u-deploy': 'deploy logged in with a key from an internal deployment host, unrelated to the attack.',
        'u-jk': 'jonas.keller logged in from an internal address after one typo; that is not the attacker.',
      },
      reason: 'The only successful login from 203.0.113.45 is for the ops account. The sudo line right after shows the same account reading /etc/shadow, which confirms the session was used.',
      takeaway: 'The success from the attacking source is the event that starts the incident.',
      hints: ['Look for "Accepted" lines in Exhibit A.', 'Match the source address of each accepted login to the attacking address.'],
      evidenceRefs: [{ artifactId: 'A', lines: [8, 9] }],
    },
    {
      id: 't3', type: 'multi', prompt: 'Which TWO actions in Exhibit A show the attacker’s activity after gaining access? Select 2.', exhibitRefs: ['A'], points: 1,
      topic: 'siem', domain: 'Security Operations', concept: 'log-correlation', selectCount: 2,
      options: [
        { id: 'a-login', text: 'Password login as ops at 09:14:47' },
        { id: 'a-shadow', text: 'sudo read of /etc/shadow at 09:15:02' },
        { id: 'a-key', text: 'Public key login as deploy at 08:58:02' },
        { id: 'a-typo', text: 'Login as jonas.keller at 09:21:16' },
      ],
      key: { ids: ['a-login', 'a-shadow'] },
      explanations: {
        'a-login': 'Correct: the successful password login from 203.0.113.45 is the attacker gaining access.',
        'a-shadow': 'Correct: the ops session used sudo to read password hashes 15 seconds after the attacker logged in.',
        'a-key': 'This happened before the attack, from an internal host with key authentication.',
        'a-typo': 'An internal user correcting one typo, unrelated to the attacking source.',
      },
      reason: 'The attacker logged in as ops at 09:14:47 and immediately used sudo to read /etc/shadow, which holds password hashes. Both lines belong to the attacker’s session; the other logins come from internal sources.',
      takeaway: 'After a confirmed login, follow the same account forward in time.',
      hints: ['Start from the attacker’s successful login in Exhibit A.', 'Which line uses the same account within a minute of that login?'],
      evidenceRefs: [{ artifactId: 'A', lines: [8, 9] }],
    },
  ],
  walkthrough: [
    { text: 'Read the alert, then scan Exhibit A for groups of "Failed password" lines by source address.', evidenceRefs: [{ artifactId: 'A', lines: [2, 3, 4, 5, 6, 7] }] },
    { text: 'The external source fails across root, admin and ops, then succeeds as ops: guessed credentials.', evidenceRefs: [{ artifactId: 'A', lines: [8] }] },
    { text: 'Follow ops forward: the sudo read of /etc/shadow is post-access activity.', evidenceRefs: [{ artifactId: 'A', lines: [9] }] },
    { text: 'Ignore the deploy key login and jonas.keller’s single typo: both are internal and normal (false positives if alerted).', evidenceRefs: [{ artifactId: 'A', lines: [1, 10, 11] }] },
  ],
  targetMinutes: [3, 5],
  fingerprint: ['sample'],
  metas: [{ falsePositives: 1, mixedFormat: false }],
};
