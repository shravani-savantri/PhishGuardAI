import React, { useState, useEffect, useRef } from 'react';
import { Button } from '../components/ui/Button';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import type { ChatMessage } from '../types';
import {
  Bot,
  User,
  Send,
  Trash2,
  Sparkles,
  ShieldCheck,
  HelpCircle,
  AlertOctagon,
  Shield,
} from 'lucide-react';

export const AssistantPage: React.FC = () => {
  const { showToast } = useToast();
  const { selectedAnalysis, setSelectedAnalysis } = useNavigation();

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [inputMessage, setInputMessage] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  const suggestedChips = [
    { label: 'Explain my latest analysis', icon: Sparkles },
    { label: 'Why is this suspicious?', icon: AlertOctagon },
    { label: 'What should I do now?', icon: HelpCircle },
    { label: 'How can I protect myself?', icon: Shield },
  ];

  const loadHistory = async () => {
    try {
      const data = await api.getChatHistory();
      setMessages(data);
    } catch (err) {
      console.error('Failed to load chat history:', err);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  const handleSendMessage = async (textToSend?: string) => {
    const text = textToSend || inputMessage;
    if (!text.trim() || isLoading) return;

    const isManualInput = !textToSend;
    setIsLoading(true);

    try {
      const response = await api.sendChatMessage(
        text,
        selectedAnalysis ? selectedAnalysis.id : null
      );
      setMessages((prev) => [...prev, response]);
      if (isManualInput) {
        setInputMessage('');
      }
    } catch (err) {
      console.error('Chat error:', err);
      const friendlyMessage =
        err instanceof Error && err.message && !err.message.includes('Traceback')
          ? err.message
          : 'The AI Security Assistant is temporarily unavailable. Please try again in a moment.';
      showToast({
        title: 'Assistant Unavailable',
        message: friendlyMessage,
        type: 'error',
      });
    } finally {
      setIsLoading(false);
    }
  };

  const handleClearChat = async () => {
    try {
      await api.clearChatHistory();
      setMessages([]);
      showToast({ title: 'Chat Cleared', message: 'Conversation history wiped.', type: 'info' });
    } catch (err) {
      console.error('Failed to clear chat:', err);
    }
  };

  return (
    <div className="space-y-4 max-w-5xl mx-auto flex flex-col h-[calc(100vh-7rem)]">
      {/* Header */}
      <div className="flex items-center justify-between pb-3 border-b border-slate-800 flex-shrink-0">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <Bot className="w-4 h-4" />
            </div>
            <h1 className="text-xl sm:text-2xl font-extrabold text-slate-100 tracking-tight">
              AI Security Assistant
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950/80 text-cyan-300 border border-cyan-800/80">
              DEFENSIVE ADVISOR
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Real-time cybersecurity advisor for threat comprehension, incident triage, and MITRE ATT&CK mitigation.
          </p>
        </div>

        <Button
          variant="ghost"
          size="sm"
          leftIcon={<Trash2 className="w-3.5 h-3.5 text-rose-400" />}
          onClick={handleClearChat}
        >
          Clear History
        </Button>
      </div>

      {/* Context Banner if an analysis is loaded */}
      {selectedAnalysis && (
        <div className="flex items-center justify-between p-3 rounded-xl bg-cyan-950/20 border border-cyan-500/30 text-xs text-cyan-200 flex-shrink-0">
          <div className="flex items-center gap-2 truncate">
            <ShieldCheck className="w-4 h-4 text-cyan-400 flex-shrink-0" />
            <span>
              <strong>Active Analysis Context</strong>: #{selectedAnalysis.id} - {selectedAnalysis.name} ({selectedAnalysis.threat_category})
            </span>
          </div>
          <button
            onClick={() => setSelectedAnalysis(null)}
            className="text-cyan-400 hover:text-cyan-200 text-xs underline ml-2 flex-shrink-0"
          >
            Clear Context
          </button>
        </div>
      )}

      {/* Chat Conversation Area */}
      <div className="flex-1 overflow-y-auto space-y-4 p-4 rounded-2xl bg-slate-950/50 border border-slate-800/80 backdrop-blur-sm">
        {messages.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center p-8 text-slate-400 space-y-3">
            <div className="w-14 h-14 rounded-2xl bg-slate-900 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <Bot className="w-7 h-7" />
            </div>
            <h3 className="text-base font-semibold text-slate-200">
              How can I assist your security triage?
            </h3>
            <p className="text-xs max-w-md leading-relaxed text-slate-400">
              Select one of the suggested prompts below or ask any question about suspicious emails, domains, payloads, or containment policies.
            </p>
          </div>
        ) : (
          messages.map((msg) => (
            <div key={msg.id} className="space-y-4">
              {/* User Message */}
              <div className="flex items-start justify-end gap-3">
                <div className="max-w-xl p-3.5 rounded-2xl rounded-tr-sm bg-gradient-to-r from-blue-600 to-cyan-600 text-white text-xs sm:text-sm shadow-md leading-relaxed">
                  {msg.user_message}
                </div>
                <div className="w-8 h-8 rounded-lg bg-slate-800 border border-slate-700 flex items-center justify-center text-cyan-400 flex-shrink-0">
                  <User className="w-4 h-4" />
                </div>
              </div>

              {/* Assistant Message */}
              <div className="flex items-start gap-3">
                <div className="w-8 h-8 rounded-lg bg-purple-950/80 border border-purple-500/40 flex items-center justify-center text-purple-300 flex-shrink-0 shadow-lg shadow-purple-950/40">
                  <Bot className="w-4 h-4" />
                </div>
                <div className="max-w-2xl p-4 rounded-2xl rounded-tl-sm bg-slate-900/90 border border-slate-800/90 text-slate-200 text-xs sm:text-sm leading-relaxed space-y-2 whitespace-pre-wrap">
                  {msg.assistant_message}
                </div>
              </div>
            </div>
          ))
        )}

        {/* Assistant Typing indicator */}
        {isLoading && (
          <div className="flex items-start gap-3 animate-in fade-in">
            <div className="w-8 h-8 rounded-lg bg-purple-950/80 border border-purple-500/40 flex items-center justify-center text-purple-300 flex-shrink-0">
              <Bot className="w-4 h-4 animate-pulse" />
            </div>
            <div className="p-3 rounded-2xl rounded-tl-sm bg-slate-900 border border-slate-800 flex items-center gap-1.5 text-xs text-cyan-400">
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
              <span>Analyzing threat intelligence & defensive playbooks...</span>
            </div>
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      {/* Suggested Prompt Chips */}
      <div className="flex flex-wrap gap-2 pt-1 flex-shrink-0">
        {suggestedChips.map((chip, i) => {
          const Icon = chip.icon;
          return (
            <button
              key={i}
              onClick={() => handleSendMessage(chip.label)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-slate-900/90 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/50 text-xs text-slate-300 hover:text-cyan-300 transition-all cursor-pointer select-none"
            >
              <Icon className="w-3.5 h-3.5 text-cyan-400" />
              <span>“{chip.label}”</span>
            </button>
          );
        })}
      </div>

      {/* Input Box */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          handleSendMessage();
        }}
        className="relative flex items-center gap-2 flex-shrink-0"
      >
        <input
          type="text"
          value={inputMessage}
          onChange={(e) => setInputMessage(e.target.value)}
          placeholder="Ask PhishGuard AI (e.g., 'What steps should I take if an employee clicked this link?')..."
          className="w-full bg-slate-950/90 border border-slate-800 focus:border-cyan-500 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20 pr-24 transition-all"
        />
        <div className="absolute right-2 flex items-center gap-1">
          <Button
            type="submit"
            variant="cyber"
            size="sm"
            disabled={!inputMessage.trim() || isLoading}
            rightIcon={<Send className="w-3.5 h-3.5" />}
          >
            Send
          </Button>
        </div>
      </form>
    </div>
  );
};
