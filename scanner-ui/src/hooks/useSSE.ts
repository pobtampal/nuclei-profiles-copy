import { useEffect, useRef, useState } from 'react';

interface SSEState {
  lines: string[];
  done: boolean;
  error: string | null;
}

/** Subscribe to an SSE endpoint. Handles reconnection up to 3 times on error. */
export function useSSE(url: string | null): SSEState {
  const [lines, setLines] = useState<string[]>([]);
  const [done,  setDone]  = useState(false);
  const [error, setError] = useState<string | null>(null);

  const retriesRef  = useRef(0);
  const cancelledRef = useRef(false);

  useEffect(() => {
    if (!url) return;

    cancelledRef.current = false;
    setLines([]);
    setDone(false);
    setError(null);

    let source: EventSource;

    function connect() {
      source = new EventSource(url as string);

      source.onmessage = (e: MessageEvent<string>) => {
        try {
          const line = JSON.parse(e.data) as string;
          setLines(prev => [...prev, line]);
          retriesRef.current = 0;
        } catch { /* ignore parse errors */ }
      };

      source.addEventListener('done', () => {
        setDone(true);
        source.close();
      });

      source.onerror = () => {
        source.close();
        if (cancelledRef.current) return;
        if (retriesRef.current < 3) {
          retriesRef.current++;
          setTimeout(connect, 1000 * retriesRef.current);
        } else {
          setError('Lost connection to stream');
        }
      };
    }

    connect();

    return () => {
      cancelledRef.current = true;
      source?.close();
    };
  }, [url]);

  return { lines, done, error };
}
