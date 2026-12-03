/** "How to use this lab" text (audit F1). Plain data so the UI renders it as text and a test can check its claims. */
export interface HowToSection { heading: string; items: string[] }

export const HOW_TO: readonly HowToSection[] = [
  {
    heading: 'What this is',
    items: [
      'Unofficial practice material written for the CompTIA CySA+ (CS0-003) objectives. It is not affiliated with or endorsed by CompTIA and contains no real exam content.',
      'It covers performance-based style tasks only: reading logs, scans, headers and rule tables, then choosing, classifying, ordering or matching. It does not practise multiple-choice recall questions.',
      'The Reporting and Communication domain is not covered. Questions draw on Security Operations, Vulnerability Management, and Incident Response and Management.',
    ],
  },
  {
    heading: 'What the scores mean',
    items: [
      'A score here shows how you did on these generated questions. It does not predict a real exam result: CompTIA compares exam scores against a cut score it sets, using its own questions, which you will not see here.',
      'Difficulty levels and practice targets are estimates by the authors, not measured against real candidates.',
    ],
  },
  {
    heading: 'Checking the content',
    items: [
      'Questions are generated from templates and checked automatically (an independent solver, consistency and realism checks). A later review checked event IDs, ATT&CK mappings, CVSS, protocol and tool formats against primary sources. The facts it could not confirm are listed for human review in the project documentation.',
      'Verify what you learn against the official CompTIA exam objectives and primary sources such as vendor documentation, MITRE ATT&CK, the FIRST CVSS specification and NIST guidance.',
      'If something looks wrong, use "Report inaccuracy" (a factual or technical error) or "Report a bad question" (unclear, unfair or more than one defensible answer) on the results screen, then download the reports from History.',
    ],
  },
  {
    heading: 'Suggested use',
    items: [
      'Start in Practice at Foundation level, read the debrief and walkthrough for every task, then move up a level.',
      'Use Exam mode and Mock for uninterrupted runs without hints.',
      'Everything stays in this browser: there are no timers, no accounts and no network calls.',
    ],
  },
];
