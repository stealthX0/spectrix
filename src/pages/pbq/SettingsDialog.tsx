import { DIFFICULTY, LEVELS } from '../../../shared/pbq/difficulty';
import { FONT_STEPS, type Settings } from '../../../shared/pbq/lists';
import { MODES } from '../../../shared/pbq/params';
import type { Level, Mode } from '../../../shared/pbq/types';
import { Btn, MODE_LABEL, Modal } from './ui';

export function SettingsDialog({ settings, set, onClose }: { settings: Settings; set: (s: Partial<Settings>) => void; onClose: () => void }) {
  const toggle = (k: 'wrap' | 'lineNumbers' | 'shortcuts', label: string) => (
    <label className="flex min-h-11 items-center gap-3"><input type="checkbox" className="size-5 accent-teal" checked={settings[k]} onChange={(e) => set({ [k]: e.target.checked })} /> {label}</label>
  );
  return (
    <Modal title="PBQ settings" onClose={onClose}>
      <div className="space-y-3 text-sm">
        <div className="flex items-center gap-2">
          <span className="mr-auto">Exhibit text size: step {settings.fontStep + 1} of {FONT_STEPS}</span>
          <Btn aria-label="A− smaller text" disabled={settings.fontStep <= 0} onClick={() => set({ fontStep: settings.fontStep - 1 })}>A−</Btn>
          <Btn aria-label="A+ larger text" disabled={settings.fontStep >= FONT_STEPS - 1} onClick={() => set({ fontStep: settings.fontStep + 1 })}>A+</Btn>
        </div>
        {toggle('wrap', 'Wrap long exhibit lines by default')}
        {toggle('lineNumbers', 'Show line numbers')}
        {toggle('shortcuts', 'Keyboard shortcuts (n, p, f, 1-9, ?)')}
        <label className="block">Default mode
          <select value={settings.mode} onChange={(e) => set({ mode: e.target.value as Mode })} className="mt-1 min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-2 text-base text-fg">
            {MODES.map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}
          </select>
        </label>
        <label className="block">Default difficulty
          <select value={settings.level} onChange={(e) => set({ level: Number(e.target.value) as Level })} className="mt-1 min-h-11 w-full rounded-lg border border-line2 bg-bg2 px-2 text-base text-fg">
            {LEVELS.map((l) => <option key={l} value={l}>{DIFFICULTY[l].label}</option>)}
          </select>
        </label>
        <p className="text-xs text-muted">Animations follow your system&apos;s reduced-motion setting. Settings are stored on this device only.</p>
      </div>
    </Modal>
  );
}
