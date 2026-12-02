/** PRACTICE-only quick reference panel (shared/pbq/quickRef.ts), with a text filter. */
import { useId, useState } from 'react';
import { filterRef } from '../../../shared/pbq/quickRef';
import { ATTACK_ATTRIBUTION } from '../../../shared/pbq/topics';
import { Modal } from './ui';

export function QuickRef({ onClose }: { onClose: () => void }) {
  const [q, setQ] = useState('');
  const id = useId();
  const sections = filterRef(q);
  return (
    <Modal title="Quick reference (practice only)" onClose={onClose} wide>
      <label htmlFor={id} className="mb-1 block text-sm text-muted">Filter</label>
      <input id={id} type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="e.g. 4624, scope, lateral" className="mb-3 min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-3 text-base text-fg" />
      {sections.length === 0 && <p className="text-sm text-muted">Nothing matches “{q}”.</p>}
      {sections.map((s) => (
        <section key={s.id} className="mb-4">
          <h3 className="mb-1 text-sm font-semibold">{s.title}</h3>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-sm sm:grid-cols-[minmax(10rem,auto)_1fr]">
            {s.rows.map(([a, b]) => (
              <div key={a} className="contents">
                <dt className="font-mono text-muted">{a}</dt>
                <dd className="mb-1 break-words sm:mb-0">{b}</dd>
              </div>
            ))}
          </dl>
          {s.note && !q && <p className="mt-1 text-xs text-muted">{s.note}</p>}
        </section>
      ))}
      <p className="text-xs text-faint">{ATTACK_ATTRIBUTION}</p>
    </Modal>
  );
}
