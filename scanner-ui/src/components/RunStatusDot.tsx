import type { RunStatus } from '../types';

interface Props {
  status: RunStatus;
  label?: boolean;
}

export default function RunStatusDot({ status, label = false }: Props) {
  const cfg = {
    running:   { dot: 'bg-wa-green animate-pulse',  text: 'text-wa-green',  word: 'Running' },
    completed: { dot: 'bg-wa-green',                text: 'text-wa-green',  word: 'Completed' },
    failed:    { dot: 'bg-wa-red',                  text: 'text-wa-red',    word: 'Failed' },
    killed:    { dot: 'bg-wa-muted',                text: 'text-wa-muted',  word: 'Killed' },
  }[status];

  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`w-2 h-2 rounded-full flex-shrink-0 ${cfg.dot}`} />
      {label && <span className={`text-xs font-medium ${cfg.text}`}>{cfg.word}</span>}
    </span>
  );
}
