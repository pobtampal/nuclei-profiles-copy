import { useState, useRef, useEffect } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  resultCount?: number;
}

const WELCOME: Message = {
  role: 'assistant',
  content:
    "Hi! I can answer questions about your scan history. Try asking things like:\n\n" +
    "\u2022 \"What critical findings did we find this week?\"\n" +
    "\u2022 \"Show me all open issues on api.example.com\"\n" +
    "\u2022 \"Any exposed admin panels from TCP scans?\"\n" +
    "\u2022 \"Summarize last month's OWASP results\"",
};

export default function Chatbot() {
  const [messages, setMessages] = useState<Message[]>([WELCOME]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [historyLoaded, setHistoryLoaded] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  // Load chat history from MongoDB on mount
  useEffect(() => {
    fetch('/api/chat/history')
      .then(res => res.json())
      .then((history: Message[]) => {
        if (history.length > 0) {
          setMessages([WELCOME, ...history]);
        }
      })
      .catch(() => {})
      .finally(() => setHistoryLoaded(true));
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  async function sendMessage() {
    if (!input.trim() || loading) return;
    const text = input;
    const userMsg: Message = { role: 'user', content: text };
    setMessages(prev => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const res = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: text,
          history: messages.slice(-6),
        }),
      });
      const data = await res.json();
      setMessages(prev => [
        ...prev,
        { role: 'assistant', content: data.answer, resultCount: data.resultCount },
      ]);
    } catch {
      setMessages(prev => [
        ...prev,
        { role: 'assistant', content: 'Sorry, something went wrong. Please try again.' },
      ]);
    } finally {
      setLoading(false);
    }
  }

  async function clearHistory() {
    await fetch('/api/chat/history', { method: 'DELETE' }).catch(() => {});
    setMessages([WELCOME]);
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  }

  return (
    <div className="flex flex-col h-[calc(100vh-4rem)] max-w-3xl">
      {/* Header */}
      <div className="mb-6 flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white mb-1">Scan Intelligence</h1>
          <p className="text-sm text-wa-muted">Ask questions about your scan history</p>
        </div>
        {messages.length > 1 && (
          <button className="btn-ghost text-xs" onClick={clearHistory}>
            Clear History
          </button>
        )}
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto space-y-4 pb-4 min-h-0">
        {!historyLoaded && (
          <div className="text-sm text-wa-muted text-center py-8">Loading history...</div>
        )}
        {historyLoaded && messages.map((msg, i) => (
          <div
            key={i}
            className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
          >
            <div
              className={`max-w-[80%] rounded-xl px-4 py-3 text-sm ${
                msg.role === 'user'
                  ? 'bg-wa-accent text-white rounded-br-sm whitespace-pre-wrap'
                  : 'bg-wa-surface border border-wa-border text-gray-200 rounded-bl-sm'
              }`}
            >
              {msg.role === 'assistant' && (
                <div className="flex items-center gap-2 mb-2 text-xs font-semibold text-wa-accent">
                  <span className="w-5 h-5 rounded-full bg-wa-accent/20 flex items-center justify-center text-[10px]">
                    W
                  </span>
                  WanAware
                </div>
              )}
              {msg.role === 'assistant' ? (
                <div className="chat-markdown">
                  <ReactMarkdown remarkPlugins={[remarkGfm]}>{msg.content}</ReactMarkdown>
                </div>
              ) : (
                msg.content
              )}
              {msg.role === 'assistant' && msg.resultCount !== undefined && (
                <div className="mt-2 text-[11px] text-wa-muted">
                  Based on {msg.resultCount} scan record{msg.resultCount !== 1 ? 's' : ''}
                </div>
              )}
            </div>
          </div>
        ))}

        {loading && (
          <div className="flex justify-start">
            <div className="bg-wa-surface border border-wa-border rounded-xl rounded-bl-sm px-4 py-3 text-sm text-wa-muted">
              <div className="flex items-center gap-2">
                <span className="w-5 h-5 rounded-full bg-wa-accent/20 flex items-center justify-center text-[10px] text-wa-accent font-semibold">
                  W
                </span>
                <span className="inline-flex gap-1">
                  <span className="animate-pulse">Thinking</span>
                  <span className="animate-bounce" style={{ animationDelay: '0ms' }}>.</span>
                  <span className="animate-bounce" style={{ animationDelay: '150ms' }}>.</span>
                  <span className="animate-bounce" style={{ animationDelay: '300ms' }}>.</span>
                </span>
              </div>
            </div>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Input bar */}
      <div className="flex-shrink-0 border-t border-wa-border pt-4">
        <div className="flex gap-3">
          <input
            className="input flex-1"
            placeholder="Ask about your scan results..."
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            disabled={loading}
          />
          <button
            className="btn-primary"
            onClick={sendMessage}
            disabled={loading || !input.trim()}
          >
            Send
          </button>
        </div>
      </div>
    </div>
  );
}
