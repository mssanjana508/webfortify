import React, { useState, useEffect, useRef } from 'react';
import { useLocation } from 'react-router-dom';
import {
  Bot,
  Send,
  User,
  Plus,
  Trash2,
  Sparkles,
  Shield,
  Loader2,
  Code2,
  HelpCircle,
  Copy,
  Check
} from 'lucide-react';
import api from '../services/api';

export default function AssistantPage() {
  const [conversations, setConversations] = useState([]);
  const [activeConvId, setActiveConvId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [inputMessage, setInputMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [activeContext, setActiveContext] = useState(null);

  const location = useLocation();
  const messagesEndRef = useRef(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages, loading]);

  // Load conversations on mount
  useEffect(() => {
    loadConversations();
  }, []);

  // Handle URL query parameters (e.g. ?finding_id=12 or ?scan_id=SCAN-...)
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const findingId = params.get('finding_id');
    const scanId = params.get('scan_id');
    const findingName = params.get('name');

    if (findingId || scanId) {
      setActiveContext({
        finding_id: findingId ? Number(findingId) : null,
        scan_id: scanId || null,
        title: findingName ? `Analysis: ${findingName}` : `Scan Audit: ${scanId}`
      });

      if (findingName) {
        setInputMessage(`Can you explain the security risk and remediation for ${findingName}?`);
      } else if (scanId) {
        setInputMessage(`Can you provide an executive summary and prioritized remediation plan for scan ${scanId}?`);
      }
    }
  }, [location.search]);

  const loadConversations = async () => {
    try {
      const resp = await api.listConversations();
      if (resp.data.success) {
        const convs = resp.data.conversations || [];
        setConversations(convs);
        if (convs.length > 0 && !activeConvId) {
          selectConversation(convs[0].id);
        }
      }
    } catch (e) {
      console.warn('Failed to load conversations', e);
    }
  };

  const selectConversation = async (convId) => {
    setActiveConvId(convId);
    try {
      const resp = await api.getConversation(convId);
      if (resp.data.success) {
        setMessages(resp.data.messages || []);
      }
    } catch (e) {
      console.warn('Failed to load messages', e);
    }
  };

  const handleNewConversation = async () => {
    try {
      const resp = await api.createConversation('New Security Consultation');
      if (resp.data.success) {
        await loadConversations();
        selectConversation(resp.data.conversation_id);
      }
    } catch (e) {
      console.warn('Create conversation error', e);
    }
  };

  const handleDeleteConversation = async (convId, e) => {
    e.stopPropagation();
    if (!window.confirm('Delete this conversation history?')) return;
    try {
      await api.deleteConversation(convId);
      if (activeConvId === convId) {
        setActiveConvId(null);
        setMessages([]);
      }
      loadConversations();
    } catch (err) {
      console.warn('Delete error', err);
    }
  };

  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!inputMessage.trim() || loading) return;

    const userText = inputMessage.trim();
    setInputMessage('');
    setLoading(true);

    // Optimistically append user message
    const tempUserMsg = {
      id: Date.now(),
      role: 'user',
      content: userText,
      created_at: new Date().toISOString()
    };
    setMessages((prev) => [...prev, tempUserMsg]);

    try {
      const payload = {
        conversation_id: activeConvId,
        message: userText,
        finding_id: activeContext?.finding_id,
        scan_id: activeContext?.scan_id
      };

      const resp = await api.sendChatMessage(payload);
      if (resp.data.success) {
        if (!activeConvId && resp.data.conversation_id) {
          setActiveConvId(resp.data.conversation_id);
          loadConversations();
        }

        const assistantMsg = {
          id: Date.now() + 1,
          role: 'assistant',
          content: resp.data.reply,
          created_at: new Date().toISOString()
        };
        setMessages((prev) => [...prev, assistantMsg]);
      }
    } catch (err) {
      const errMsg = {
        id: Date.now() + 1,
        role: 'assistant',
        content: `Error: ${err.response?.data?.error || 'Unable to connect to security AI assistant engine.'}`,
        created_at: new Date().toISOString()
      };
      setMessages((prev) => [...prev, errMsg]);
    } finally {
      setLoading(false);
    }
  };

  const quickPrompts = [
    'How do I implement Strict Content-Security-Policy in Nginx?',
    'Explain the danger of Missing HSTS and SSL Stripping attacks.',
    'How do parameterized queries prevent SQL Injection?',
    'What is the difference between Reflected and Stored XSS?',
  ];

  return (
    <div className="h-[calc(100vh-8rem)] max-w-7xl mx-auto flex flex-col md:flex-row gap-6">
      {/* Sidebar: Conversation List */}
      <div className="w-full md:w-72 bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex flex-col backdrop-blur-md shrink-0">
        <button
          onClick={handleNewConversation}
          className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs hover:brightness-110 shadow-sm transition-all mb-4"
        >
          <Plus className="w-4 h-4" />
          <span>New Consultation</span>
        </button>

        <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
          {conversations.map((c) => (
            <div
              key={c.id}
              onClick={() => selectConversation(c.id)}
              className={`p-2.5 rounded-xl text-xs cursor-pointer flex items-center justify-between group transition-all ${
                activeConvId === c.id
                  ? 'bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/60'
              }`}
            >
              <span className="truncate flex-1 font-mono">{c.title}</span>
              <button
                onClick={(e) => handleDeleteConversation(c.id, e)}
                className="opacity-0 group-hover:opacity-100 p-1 text-slate-500 hover:text-rose-400 transition-opacity"
                title="Delete"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
          {conversations.length === 0 && (
            <div className="text-center py-8 text-xs text-slate-600 font-mono">
              No conversations yet.
            </div>
          )}
        </div>

        <div className="pt-3 border-t border-slate-800 text-[10px] text-slate-500 font-mono flex items-center gap-1.5">
          <Bot className="w-3.5 h-3.5 text-cyan-400" />
          <span>WEBFORTIFY GPT Intelligence v2.0</span>
        </div>
      </div>

      {/* Main Chat Workspace */}
      <div className="flex-1 bg-slate-900/80 border border-slate-800 rounded-2xl flex flex-col backdrop-blur-md overflow-hidden">
        {/* Chat Top Banner */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-950/40">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/20 text-cyan-400 flex items-center justify-center">
              <Bot className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white tracking-wide flex items-center gap-2">
                <span>WEBFORTIFY GPT</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
                  AI Security Expert
                </span>
              </h3>
              <p className="text-[11px] text-slate-400 font-mono">
                Evidence-grounded vulnerability explanations & remediation recipes
              </p>
            </div>
          </div>

          {activeContext && (
            <div className="hidden sm:flex items-center gap-1.5 px-3 py-1 rounded-lg bg-slate-900 border border-cyan-500/30 text-cyan-300 text-xs font-mono">
              <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
              <span className="truncate max-w-[200px]">{activeContext.title}</span>
            </div>
          )}
        </div>

        {/* Messages Stream */}
        <div className="flex-1 p-6 overflow-y-auto space-y-4">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto space-y-6">
              <div className="w-14 h-14 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-lg shadow-cyan-500/10">
                <Bot className="w-7 h-7" />
              </div>
              <div>
                <h4 className="text-base font-bold text-white">
                  How can WEBFORTIFY GPT assist your security audit?
                </h4>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                  Ask conceptual questions regarding the OWASP Top 10, request framework-specific defense code, or click <strong>Ask GPT</strong> on any detected vulnerability finding.
                </p>
              </div>

              {/* Quick Prompts */}
              <div className="grid grid-cols-1 gap-2 w-full text-left">
                {quickPrompts.map((p, idx) => (
                  <button
                    key={idx}
                    onClick={() => setInputMessage(p)}
                    className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800 hover:border-cyan-500/40 text-xs text-slate-300 hover:text-white transition-all font-mono"
                  >
                    &rarr; {p}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((m, idx) => {
              const isUser = m.role === 'user';
              return (
                <div
                  key={idx}
                  className={`flex gap-3 ${isUser ? 'justify-end' : 'justify-start'}`}
                >
                  {!isUser && (
                    <div className="w-8 h-8 rounded-lg bg-cyan-500/20 text-cyan-400 flex items-center justify-center shrink-0 mt-1">
                      <Bot className="w-4 h-4" />
                    </div>
                  )}

                  <div
                    className={`max-w-[85%] p-4 rounded-2xl text-xs sm:text-sm leading-relaxed ${
                      isUser
                        ? 'bg-gradient-to-r from-cyan-600 to-blue-600 text-slate-950 font-medium rounded-br-none shadow-md shadow-cyan-500/10'
                        : 'bg-slate-950/80 border border-slate-800 text-slate-200 rounded-bl-none shadow-md whitespace-pre-wrap font-sans'
                    }`}
                  >
                    {m.content}
                  </div>

                  {isUser && (
                    <div className="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center shrink-0 mt-1">
                      <User className="w-4 h-4" />
                    </div>
                  )}
                </div>
              );
            })
          )}

          {loading && (
            <div className="flex gap-3 justify-start">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/20 text-cyan-400 flex items-center justify-center shrink-0">
                <Bot className="w-4 h-4" />
              </div>
              <div className="p-4 rounded-2xl bg-slate-950 border border-slate-800 text-slate-400 text-xs flex items-center gap-2">
                <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
                <span>Formulating cybersecurity guidance...</span>
              </div>
            </div>
          )}

          <div ref={messagesEndRef} />
        </div>

        {/* Input Bar */}
        <form onSubmit={handleSendMessage} className="p-4 border-t border-slate-800 bg-slate-950/40">
          <div className="relative flex items-center">
            <input
              type="text"
              value={inputMessage}
              onChange={(e) => setInputMessage(e.target.value)}
              placeholder="Ask WEBFORTIFY GPT about vulnerabilities, remediation code, or OWASP concepts..."
              disabled={loading}
              className="w-full pl-4 pr-12 py-3 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm font-sans focus:outline-none focus:border-cyan-500/60 transition-all placeholder:text-slate-600"
            />
            <button
              type="submit"
              disabled={loading || !inputMessage.trim()}
              className="absolute right-2 p-2 rounded-lg bg-cyan-500 text-slate-950 hover:brightness-110 disabled:opacity-40 transition-all"
              title="Send Message"
            >
              <Send className="w-4 h-4" />
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
