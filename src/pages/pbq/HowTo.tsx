/** "How to use this lab": limits of the practice material, rendered as plain text (audit F1). */
import { HOW_TO } from '../../../shared/pbq/howTo';
import { Modal } from './ui';

export function HowToDialog({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="How to use this lab" onClose={onClose} wide>
      {HOW_TO.map((s) => (
        <section key={s.heading} className="mb-3">
          <h3 className="font-semibold">{s.heading}</h3>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm">{s.items.map((x) => <li key={x}>{x}</li>)}</ul>
        </section>
      ))}
    </Modal>
  );
}
