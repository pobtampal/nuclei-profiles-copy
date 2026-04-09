const CONFIG: Record<string, { bg: string; text: string; border: string }> = {
  critical: { bg: 'bg-red-500/10',    text: 'text-red-400',    border: 'border-red-500/30' },
  high:     { bg: 'bg-orange-500/10', text: 'text-orange-400', border: 'border-orange-500/30' },
  medium:   { bg: 'bg-yellow-500/10', text: 'text-yellow-400', border: 'border-yellow-500/30' },
  low:      { bg: 'bg-green-500/10',  text: 'text-green-400',  border: 'border-green-500/30' },
  info:     { bg: 'bg-blue-500/10',   text: 'text-blue-400',   border: 'border-blue-500/30' },
};

const DEFAULT = { bg: 'bg-wa-surface2', text: 'text-wa-muted', border: 'border-wa-border' };

interface Props {
  severity: string;
  size?: 'sm' | 'md';
}

export default function SeverityBadge({ severity, size = 'md' }: Props) {
  const s   = severity.toLowerCase();
  const cfg = CONFIG[s] ?? DEFAULT;
  const px  = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center rounded-full border font-semibold uppercase
                  tracking-wide whitespace-nowrap ${px} ${cfg.bg} ${cfg.text} ${cfg.border}`}
    >
      {s}
    </span>
  );
}
