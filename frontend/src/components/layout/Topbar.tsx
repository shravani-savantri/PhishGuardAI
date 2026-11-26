import React, { useState, useRef, useEffect } from 'react';
import { useNavigation } from '../../context/NavigationContext';
import {
  Search,
  Bell,
  Sun,
  Moon,
  Menu,
  ShieldCheck,
  Radio,
  ExternalLink,
} from 'lucide-react';

interface TopbarProps {
  onOpenMobileMenu: () => void;
  isSidebarCollapsed: boolean;
}

export const Topbar: React.FC<TopbarProps> = ({
  onOpenMobileMenu,
  isSidebarCollapsed,
}) => {
  const {
    globalSearchQuery,
    setGlobalSearchQuery,
    setCurrentPage,
  } = useNavigation();

  const [isNotificationsOpen, setIsNotificationsOpen] = useState(false);
  const [isOledMode, setIsOledMode] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);

  // Close notifications on outside click
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setIsNotificationsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (globalSearchQuery.trim()) {
      setCurrentPage('history');
    }
  };

  const toggleTheme = () => {
    setIsOledMode(!isOledMode);
    document.documentElement.classList.toggle('oled-mode');
  };

  const mockNotifications = [
    {
      id: '1',
      title: 'High-Risk Phishing Email Detected',
      time: '12m ago',
      level: 'critical',
    },
    {
      id: '2',
      title: 'Suspicious Double-Extension Archive Flagged',
      time: '45m ago',
      level: 'high',
    },
    {
      id: '3',
      title: 'Brand Impersonation Threat Sinkholed',
      time: '2h ago',
      level: 'medium',
    },
  ];

  return (
    <header
      className={`h-16 fixed top-0 right-0 z-30 bg-slate-950/80 backdrop-blur-xl border-b border-cyan-500/15 flex items-center justify-between px-4 lg:px-8 transition-all duration-300 ${
        isSidebarCollapsed ? 'left-0 lg:left-20' : 'left-0 lg:left-64'
      }`}
    >
      {/* Left Area: Mobile Menu + Global Search */}
      <div className="flex items-center gap-3 flex-1 max-w-xl">
        <button
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 text-slate-400 hover:text-cyan-400 hover:bg-slate-900 rounded-lg"
        >
          <Menu className="w-5 h-5" />
        </button>

        <form onSubmit={handleSearchSubmit} className="relative w-full max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={globalSearchQuery}
            onChange={(e) => setGlobalSearchQuery(e.target.value)}
            placeholder="Search threats, hashes, domains, or emails..."
            className="w-full bg-slate-900/80 border border-slate-800 focus:border-cyan-500/50 rounded-xl pl-10 pr-4 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20 transition-all"
          />
        </form>
      </div>

      {/* Right Area: Status + Notifications + Theme + Profile */}
      <div className="flex items-center gap-3">
        {/* SOC Live Pulse */}
        <div className="hidden sm:flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-950/40 border border-emerald-500/30 text-emerald-400 text-xs font-mono">
          <Radio className="w-3.5 h-3.5 animate-pulse" />
          <span>SOC LIVE</span>
        </div>

        {/* Notifications */}
        <div className="relative" ref={dropdownRef}>
          <button
            onClick={() => setIsNotificationsOpen(!isNotificationsOpen)}
            className="relative p-2 text-slate-400 hover:text-cyan-400 hover:bg-slate-900 rounded-lg transition-colors"
            title="Security Notifications"
          >
            <Bell className="w-5 h-5" />
            <span className="absolute top-1.5 right-1.5 w-2.5 h-2.5 bg-red-500 rounded-full ring-2 ring-slate-950 animate-pulse" />
          </button>

          {isNotificationsOpen && (
            <div className="absolute right-0 mt-2 w-80 rounded-2xl bg-slate-900 border border-cyan-500/25 shadow-2xl shadow-cyan-950/40 p-3 z-50 animate-in fade-in zoom-in-95">
              <div className="flex items-center justify-between px-2 py-1.5 border-b border-slate-800">
                <span className="text-xs font-semibold text-slate-200">Security Alerts</span>
                <span className="text-[10px] text-cyan-400 font-mono">3 UNREAD</span>
              </div>
              <div className="py-2 space-y-1">
                {mockNotifications.map((n) => (
                  <div
                    key={n.id}
                    onClick={() => {
                      setIsNotificationsOpen(false);
                      setCurrentPage('dashboard');
                    }}
                    className="p-2.5 rounded-lg hover:bg-slate-800/80 cursor-pointer transition-colors"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-slate-200 truncate">{n.title}</span>
                      <span className="text-[10px] text-slate-500 flex-shrink-0">{n.time}</span>
                    </div>
                  </div>
                ))}
              </div>
              <button
                onClick={() => {
                  setIsNotificationsOpen(false);
                  setCurrentPage('history');
                }}
                className="w-full text-center py-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center justify-center gap-1 border-t border-slate-800"
              >
                View all alerts in history <ExternalLink className="w-3 h-3" />
              </button>
            </div>
          )}
        </div>

        {/* Theme Mode Toggle */}
        <button
          onClick={toggleTheme}
          className="p-2 text-slate-400 hover:text-cyan-400 hover:bg-slate-900 rounded-lg transition-colors"
          title={isOledMode ? 'Switch to Dark Navy' : 'Switch to OLED Pitch Black'}
        >
          {isOledMode ? <Sun className="w-5 h-5 text-amber-400" /> : <Moon className="w-5 h-5" />}
        </button>

        {/* User Profile / SOC Analyst */}
        <div
          onClick={() => setCurrentPage('settings')}
          className="flex items-center gap-2.5 pl-2 py-1 cursor-pointer group"
          title="SOC Analyst Profile"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-cyan-600 to-indigo-600 flex items-center justify-center text-white text-xs font-bold ring-1 ring-cyan-400/40 group-hover:ring-cyan-400 transition-all">
            SA
          </div>
          <div className="hidden md:flex flex-col text-left">
            <span className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors flex items-center gap-1">
              SecOps Lead <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            </span>
            <span className="text-[10px] text-slate-500 font-mono">ID: SEC-8941</span>
          </div>
        </div>
      </div>
    </header>
  );
};
