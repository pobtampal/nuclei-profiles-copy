import { useEffect, useRef, useState } from 'react';

interface TerminalProps {
  lines: string[];
  height?: string;
  placeholder?: string;
}

export default function Terminal({ lines, height = 'h-96', placeholder }: TerminalProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [atBottom, setAtBottom] = useState(true);

  // Auto-scroll when new lines arrive, if user is at the bottom
  useEffect(() => {
    if (atBottom && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [lines, atBottom]);

  const handleScroll = () => {
    const el = containerRef.current;
    if (!el) return;
    const isAtBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 30;
    setAtBottom(isAtBottom);
  };

  const jumpToBottom = () => {
    if (containerRef.current) {
      containerRef.current.scrollTo({ top: containerRef.current.scrollHeight, behavior: 'smooth' });
    }
    setAtBottom(true);
  };

  // Colour-code common log patterns
  function colourLine(line: string): string {
    if (/\[runner error\]|FAIL|error|Error/.test(line)) return 'text-wa-red';
    if (/WARN|warning/i.test(line))                       return 'text-wa-yellow';
    if (/\[INF\]|INFO|success|Success/i.test(line))       return 'text-wa-green';
    return 'text-green-400';
  }

  return (
    <div className="relative rounded-xl overflow-hidden border border-wa-border bg-black">
      {/* Title bar */}
      <div className="flex items-center gap-1.5 px-4 py-2 bg-wa-surface2 border-b border-wa-border">
        <span className="w-3 h-3 rounded-full bg-wa-red opacity-70" />
        <span className="w-3 h-3 rounded-full bg-wa-yellow opacity-70" />
        <span className="w-3 h-3 rounded-full bg-wa-green opacity-70" />
        <span className="ml-2 text-xs text-wa-muted font-mono">terminal output</span>
        <span className="ml-auto text-xs text-wa-muted">{lines.length} lines</span>
      </div>

      <div
        ref={containerRef}
        onScroll={handleScroll}
        className={`${height} overflow-y-auto p-4 font-mono text-xs leading-relaxed`}
      >
        {lines.length === 0 && (
          <div className="text-wa-muted italic">
            {placeholder ?? 'Waiting for output…'}
          </div>
        )}
        {lines.map((line, i) => (
          <div key={i} className={colourLine(line)}>
            {line || '\u00A0'}
          </div>
        ))}
      </div>

      {!atBottom && lines.length > 0 && (
        <button
          onClick={jumpToBottom}
          className="absolute bottom-4 right-4 bg-wa-surface border border-wa-border
                     text-xs text-wa-muted px-3 py-1 rounded-full hover:text-white
                     hover:border-wa-accent transition-colors"
        >
          ↓ Jump to bottom
        </button>
      )}
    </div>
  );
}
