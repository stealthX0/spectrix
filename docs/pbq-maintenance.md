# Maintaining PBQ templates with flagged-question exports

1. In the debrief, **Report a bad question** saves `{code, task id, note}` locally (note capped at 500 characters).
2. In **History → Your data**, **Download flagged (JSON)** or **(Markdown)** exports every report with the code, the task
   text, the candidate's answer, the key and the note.
3. Hand the file to a maintainer or coding assistant. Each code (`templateId@version/seed/level`) regenerates the PBQ
   exactly: paste it into the lab's "Have a code?" box, or reproduce it in a script:

   ```ts
   import { parseCode } from '../shared/pbq/code';
   import { generate } from '../shared/pbq/generate';
   import { TOPIC_LOADERS } from '../shared/pbq/registry';
   ```

   (load the topic with `TOPIC_LOADERS[topic]()`, then `generate([template], seed, level)`).
4. Fix the template, add a regression assertion (for example a seed-specific check in a new test), and **bump the
   template `version`** in both the template and `shared/pbq/manifest.ts` when output for existing seeds changes. Stored
   drafts with the old version are discarded with an explanation, and History marks old attempts "a replay may differ".
5. Run `npm run test:pbq` and `npm run pbq:sample`, then review the changed sample in `docs/pbq-samples/`.

Self-check failures seen by users (`spectrix.pbq.selfcheck.v1`) indicate a template whose solver disagreed with its key
for some seed; reproduce with the recorded code and fix the construction or the solver.
