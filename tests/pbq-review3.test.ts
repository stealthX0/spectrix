/** Review-3 rules: structure targets, the guard's opt-in enforcement, reference ablation and the Mixed leak-free pick. */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { referenceAblationProblems } from '../shared/pbq/audit/ablation';
import { blindScores, crossTaskLeakProblems, structureProblems } from '../shared/pbq/audit/difficulty';
import { DIFFICULTY, LEVELS } from '../shared/pbq/difficulty';
import { assemble, buildSegments, generate } from '../shared/pbq/generate';
import { checkBuilt } from '../shared/pbq/guard';
import { validChains } from '../shared/pbq/registry';
import { optionByText } from '../shared/pbq/solverView';
import { ev, referenceExhibit, single } from '../shared/pbq/templates/helpers';
import type { Artifact, GeneratedPbq, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../shared/pbq/types';
import { allTemplates } from './pbq-support';

/* A tiny template: who ran an admin tool that the reference exhibit does not approve for them? */
const USERS = ['ana.ruiz', 'ben.okafor', 'chen.li', 'dara.kim', 'eli.stone', 'fay.moss'];
const TOOLS = ['psexec.exe', 'adexplorer.exe', 'procdump.exe', 'wmic.exe', 'rclone.exe'];

function fixture(opts: { cheat?: boolean; review3?: boolean; lines?: number } = {}): PbqTemplate<{ bad: number; tools: string[] }> {
  return {
    id: 'fixture-ref', version: 1, topic: 'windows', domain: 'Security Operations', name: 'fixture', concepts: ['x'], variants: ['v'], provides: [], accepts: [],
    review3: opts.review3,
    drawFacts: (r) => ({ bad: r.facts.int(0, USERS.length - 1), tools: USERS.map((_, i) => TOOLS[i % TOOLS.length]) }),
    build(fa, r): PbqSegment {
      const n = opts.lines ?? 36;
      // Every user runs their approved tool; the bad user also runs one approved only for someone else.
      const rows = Array.from({ length: n }, (_, i) => `2025-01-01T10:${String(i).padStart(2, '0')}:07Z WS-0${i % 6} ${USERS[i % 6]} ran ${fa.tools[i % 6]}`);
      const odd = (fa.bad + 1) % USERS.length;
      rows[n - 1] = `2025-01-01T10:${String(n - 1).padStart(2, '0')}:07Z WS-09 ${USERS[fa.bad]} ran ${fa.tools[odd] === fa.tools[fa.bad] ? 'rclone.exe' : fa.tools[odd]}`;
      const A: Artifact = { id: 'A', kind: 'log', title: 'EDR process starts', lines: rows };
      const B: Artifact = { id: 'B', kind: 'table', title: 'Logon summary', lines: ['user   logons', '-----  ------', ...USERS.map((u) => `${u} 3`)] };
      const C = referenceExhibit({ id: 'C', title: 'Approved administrative tools', source: 'IT operations', columns: ['User', 'Approved tool'], rows: USERS.map((u, i) => [u, fa.tools[i]]) });
      const t = single({
        id: 'who', topic: 'windows', exhibitRefs: ['A', 'C'], concept: 'x', prompt: 'Which user ran a tool that is not approved for them?',
        options: USERS.map((u) => ({ id: `u-${u}`, text: u, why: `${u} is a user in the fixture and this explanation is long enough.` })), correct: `u-${USERS[fa.bad]}`,
        reason: 'The fixture reason must be at least forty characters long to validate.', takeaway: 'Correlate with the reference.', hints: ['Read the reference exhibit.', 'Compare tools per user.'],
        evidence: [ev('A', [n]), ev('C', [fa.bad + 3])], plausible: [`u-${USERS[odd]}`],
      }, r.order);
      return { templateId: 'fixture-ref', title: 'Fixture', intro: 'Fixture intro.', context: 'Fixture context.', variant: 'v', artifacts: [A, B, C], tasks: [t, t, t, t, t, t].map((x, i) => ({ ...x, id: i ? `who${i}` : 'who' })), walkthrough: [{ text: 'a' }, { text: 'b' }, { text: 'c' }], meta: { falsePositives: 1, mixedFormat: false }, fingerprint: [] };
    },
    solve(seg: SolverView): SolverResult {
      const A = seg.artifacts.find((a) => a.id === 'A')!;
      const C = seg.artifacts.find((a) => a.id === 'C')!;
      const approved = new Map(C.lines.slice(2).map((l) => l.trim().split(/\s+/) as [string, string]));
      const runs = A.lines.map((l) => l.split(' ')).map((c) => ({ user: c[2], tool: c[4] }));
      // The cheating solver ignores the reference and takes whoever ran a tool from an unusual host (WS-09).
      const bad = opts.cheat ? A.lines.find((l) => l.includes(' WS-09 '))!.split(' ')[2] : [...new Set(runs.filter((x) => approved.get(x.user) !== x.tool).map((x) => x.user))];
      const users = Array.isArray(bad) ? bad : [bad];
      if (users.length !== 1) return { keys: {}, problems: [`expected one user, found ${users.length}`] };
      const keys: SolverResult['keys'] = {};
      for (const t of seg.tasks) { const id = optionByText(t, users[0]); if (id) keys[t.id] = { ids: [id] }; }
      return { keys, problems: [] };
    },
  };
}

describe('reference ablation', () => {
  it('passes when the solver needs the reference exhibit', () => {
    const t = fixture();
    for (let s = 1; s <= 20; s++) {
      const seg = buildSegments([t], s, 2)[0].segment;
      assert.deepEqual(referenceAblationProblems(t, seg, 2), []);
    }
  });

  it('flags a task that cites the reference exhibit but is answerable without it', () => {
    const t = fixture({ cheat: true });
    const seg = buildSegments([t], 3, 2)[0].segment;
    assert.match(referenceAblationProblems(t, seg, 2).join('\n'), /task who cites the reference exhibit but the solver answers it the same without it/);
  });
});

describe('structure rules', () => {
  it('a reference exhibit built by the helper is a table with role "reference"', () => {
    const a = referenceExhibit({ id: 'C', title: 'Asset inventory', source: 'CMDB', columns: ['Host', 'Owner'], rows: [['WS-01', 'Finance']] });
    assert.equal(a.kind, 'table');
    assert.equal(a.role, 'reference');
    assert.equal(a.lines.length, 3);
  });

  it('passes a PBQ that meets the L2 targets', () => {
    const pbq = generate([fixture()], 5, 2);
    const p = structureProblems(pbq, 2).filter((x) => !/near-miss|tasks need two|cited evidence|options/.test(x));
    assert.deepEqual(p, []);
  });

  it('reports each missing target', () => {
    const base = generate([fixture({ lines: 12 })], 5, 2);
    const noRef: GeneratedPbq = { ...base, artifacts: base.artifacts.slice(0, 2).map((a) => ({ ...a, role: undefined })), tasks: base.tasks.map((t): Task => ({ ...t, evidenceRefs: t.evidenceRefs.filter((e) => e.artifactId !== 'C'), plausible: undefined, options: t.options.slice(0, 3) })) };
    const p = structureProblems(noRef, 2).join('\n');
    assert.match(p, /2 exhibits \(need 3\)/);
    assert.match(p, /no reference exhibit/);
    assert.match(p, /0 tasks need two exhibits \(need 2\)/);
    assert.match(p, /0 tasks cite the reference exhibit/);
    assert.match(p, /longest log has 12 data lines \(want 30-50\)/);
    assert.match(p, /has 3 options \(need 5\)/);
    assert.match(p, /0 tasks with a near-miss distractor \(need 2\)/);
  });

  it('targets keep exhibits exam-sized and grow with the level', () => {
    for (const l of LEVELS) assert.ok(DIFFICULTY[l].targets.logLines[1] <= 75);
    assert.ok(DIFFICULTY[3].targets.minCorrelation > DIFFICULTY[2].targets.minCorrelation);
    assert.ok(DIFFICULTY[3].targets.maxBlind! < DIFFICULTY[2].targets.maxBlind!);
  });

  it('the guard enforces the targets only for templates that opt in', () => {
    const run = (t: PbqTemplate) => { const built = buildSegments([t], 5, 2); return checkBuilt(built, assemble(built, 5, 2), 2 as Level).filter((x) => x.startsWith('structure:')); };
    assert.deepEqual(run(fixture({ lines: 12 })), []);
    assert.ok(run(fixture({ lines: 12, review3: true })).some((x) => /longest log/.test(x)));
  });
});

describe('templates that opt in to review 3', () => {
  it('meet the targets, keep blind tricks under the limit and need their reference exhibit', async () => {
    const opted = (await allTemplates()).filter((t) => t.review3);
    for (const t of opted) for (const level of LEVELS) {
      const blind: number[] = [];
      for (let s = 1; s <= 30; s++) {
        const built = buildSegments([t], s, level);
        const pbq = assemble(built, s, level);
        assert.deepEqual(structureProblems(pbq, level), [], `${t.id} L${level} seed ${s}`);
        assert.deepEqual(referenceAblationProblems(t, built[0].segment, level), [], `${t.id} L${level} seed ${s}`);
        blind.push(blindScores(pbq).best.score);
      }
      // Averages each PBQ's best trick, which is at least as strict as the best single trick over all seeds.
      const max = DIFFICULTY[level].targets.maxBlind;
      const avg = blind.reduce((a, b) => a + b, 0) / blind.length;
      if (max !== undefined) assert.ok(avg <= max, `${t.id} L${level}: blind tricks score ${(avg * 100).toFixed(0)}% (max ${max * 100}%)`);
    }
  });
});

describe('leak-free tasks', () => {
  it('no template builds two tasks where one names the other’s answer', async () => {
    for (const t of await allTemplates()) for (const level of LEVELS) for (let s = 1; s <= 15; s++) {
      const seg = buildSegments([t], s, level)[0].segment;
      assert.deepEqual(crossTaskLeakProblems(seg.tasks, seg.artifacts), [], `${t.id} L${level} seed ${s}`);
    }
  });

  it('Mixed chains pick shown tasks that do not answer each other', async () => {
    const all = await allTemplates();
    for (const c of validChains()) for (const s of [1, 2]) {
      const p = generate(c.map((m) => all.find((t) => t.id === m.id)!), s, 2);
      assert.deepEqual(crossTaskLeakProblems(p.tasks, p.artifacts), [], `${p.code}`);
    }
  });
});
