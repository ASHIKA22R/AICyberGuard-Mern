import React, { useEffect, useMemo, useState, useRef, useCallback } from 'react';
import { createRoot } from 'react-dom/client';
import {
  ShieldCheck, ShieldAlert, Link2, MessageSquareText, LayoutDashboard, History,
  LogOut, Search, Trash2, Download, ArrowUpRight, Activity, LockKeyhole,
  Eye, EyeOff, Moon, Sun, RefreshCw, AlertTriangle, CheckCircle2, XCircle,
  LoaderCircle, Menu, Bot, Send, Mail, X, Sparkles, TrendingUp, Shield,
  ChevronDown, ChevronUp, Zap, BarChart3, Clock, Filter
} from 'lucide-react';
import {
  ResponsiveContainer, PieChart, Pie, Cell, Tooltip,
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Legend
} from 'recharts';
import './style.css';

const API = import.meta.env.VITE_API_URL || 'http://localhost:5000/api';
const COLORS = { SAFE: '#2dd4a7', SUSPICIOUS: '#fbbf24', 'HIGH RISK': '#fb7185' };
const TYPE_COLORS = { URL: '#818cf8', MESSAGE: '#38bdf8', EMAIL: '#fb923c' };

/* ─────────────────────────────── APP ROOT ─────────────────────────────── */
function App() {
  const [token, setToken] = useState(() => localStorage.getItem('cg_token') || '');
  const [user, setUser] = useState(() => { try { return JSON.parse(localStorage.getItem('cg_user') || 'null'); } catch { return null; } });
  const [authMode, setAuthMode] = useState(() => new URLSearchParams(window.location.search).has('resetToken') ? 'reset' : 'login');
  const [resetToken] = useState(() => new URLSearchParams(window.location.search).get('resetToken') || '');
  const [authForm, setAuthForm] = useState({ name: '', email: '', password: '' });
  const [authError, setAuthError] = useState('');
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState('overview');
  const [scanType, setScanType] = useState('URL');
  const [scanInput, setScanInput] = useState('');
  const [scanBusy, setScanBusy] = useState(false);
  const [scanError, setScanError] = useState('');
  const [latest, setLatest] = useState(null);
  const [stats, setStats] = useState({ total: 0, counts: { SAFE: 0, SUSPICIOUS: 0, 'HIGH RISK': 0 }, recent: [], timeline: [], typeCounts: { URL: 0, MESSAGE: 0, EMAIL: 0 } });
  const [scans, setScans] = useState([]);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [dark, setDark] = useState(() => localStorage.getItem('cg_theme') !== 'light');
  const [mobileNav, setMobileNav] = useState(false);
  const [notice, setNotice] = useState('');
  const [chatOpen, setChatOpen] = useState(false);
  const headers = useMemo(() => ({ 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }), [token]);

  async function request(path, options = {}) {
    const response = await fetch(`${API}${path}`, { ...options, headers: { ...headers, ...(options.headers || {}) } });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) { if (response.status === 401 && token) logout(); throw new Error(data.message || 'Request failed.'); }
    return data;
  }

  function saveSession(data) { localStorage.setItem('cg_token', data.token); localStorage.setItem('cg_user', JSON.stringify(data.user)); setToken(data.token); setUser(data.user); }
  function logout() { localStorage.removeItem('cg_token'); localStorage.removeItem('cg_user'); setToken(''); setUser(null); setStats({ total: 0, counts: { SAFE: 0, SUSPICIOUS: 0, 'HIGH RISK': 0 }, recent: [], timeline: [], typeCounts: {} }); setScans([]); setLatest(null); setPage('overview'); }

  async function submitAuth(e) {
    e.preventDefault(); setBusy(true); setAuthError('');
    try {
      const endpoint = authMode === 'forgot' ? 'forgot-password' : authMode === 'reset' ? 'reset-password' : authMode;
      const payload = authMode === 'reset' ? { token: resetToken, password: authForm.password } : authMode === 'forgot' ? { email: authForm.email } : authForm;
      const data = await fetch(`${API}/auth/${endpoint}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      const json = await data.json();
      if (!data.ok) throw new Error(json.message || 'Authentication failed.');
      if (authMode === 'forgot') { setNotice(json.message); setAuthMode('login'); setAuthForm({ name: '', email: authForm.email, password: '' }); }
      else if (authMode === 'reset') { setNotice(json.message); window.history.replaceState({}, '', window.location.pathname); setAuthMode('login'); setAuthForm({ name: '', email: '', password: '' }); }
      else saveSession(json);
    } catch (e) { setAuthError(e.message || 'Cannot connect to API. Is the backend running?'); }
    finally { setBusy(false); }
  }

  const handleGoogleLogin = useCallback(async (credential) => {
    setBusy(true); setAuthError('');
    try {
      const res = await fetch(`${API}/auth/google`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ credential }) });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.message || `Google login failed (HTTP ${res.status}).`);
      saveSession(json);
    } catch (e) { setAuthError(e.message || 'Google login failed. Check your Google OAuth configuration and backend.'); }
    finally { setBusy(false); }
  }, []);

  async function refreshData() {
    try {
      const [s, h] = await Promise.all([request('/scans/stats'), request('/scans?limit=250')]);
      setStats(s); setScans(h.scans || []);
    } catch (e) { setNotice(e.message); }
  }

  useEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light'; localStorage.setItem('cg_theme', dark ? 'dark' : 'light'); }, [dark]);
  useEffect(() => { if (token) { request('/auth/me').then(d => { setUser(d.user); localStorage.setItem('cg_user', JSON.stringify(d.user)); }).catch(() => {}); refreshData(); } }, [token]);
  useEffect(() => { if (!notice) return; const t = setTimeout(() => setNotice(''), 5000); return () => clearTimeout(t); }, [notice]);

  async function runScan(e) {
    e.preventDefault();
    if (!scanInput.trim()) return setScanError('Enter something to analyze.');
    setScanBusy(true); setScanError(''); setLatest(null);
    try {
      const d = await request('/scans', { method: 'POST', body: JSON.stringify({ type: scanType, input: scanInput.trim() }) });
      setLatest(d.scan); setScanInput('');
      await refreshData(); setPage('overview');
    } catch (e) { setScanError(e.message); }
    finally { setScanBusy(false); }
  }

  async function deleteScan(id) {
    try { await request(`/scans/${id}`, { method: 'DELETE' }); await refreshData(); setNotice('Scan removed from history.'); }
    catch (e) { setNotice(e.message); }
  }

  async function clearHistory() {
    if (!confirm('Delete all your saved scan records? This cannot be undone.')) return;
    try { await request('/scans', { method: 'DELETE' }); setLatest(null); await refreshData(); setNotice('Scan history cleared.'); }
    catch (e) { setNotice(e.message); }
  }

  function exportCSV() {
    const rows = [['Date', 'Type', 'Input', 'Risk', 'Score', 'Findings', 'AI Feedback'],
      ...filteredScans.map(s => [new Date(s.createdAt).toISOString(), s.type, s.input, s.risk, s.score, (s.findings || []).join('; '), s.aiFeedback || ''])];
    const csv = rows.map(row => row.map(v => `"${String(v ?? '').replaceAll('"', '""')}"`).join(',')).join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
    const a = document.createElement('a'); a.href = url; a.download = 'cyberguard-scan-history.csv'; a.click(); URL.revokeObjectURL(url);
  }

  const filteredScans = scans.filter(s =>
    (riskFilter === 'ALL' || s.risk === riskFilter) &&
    (typeFilter === 'ALL' || s.type === typeFilter) &&
    `${s.input} ${s.type} ${s.risk} ${(s.findings || []).join(' ')}`.toLowerCase().includes(search.toLowerCase())
  );

  const pieData = Object.entries(stats.counts || {}).map(([name, value]) => ({ name, value })).filter(d => d.value > 0);
  const typeData = Object.entries(stats.typeCounts || {}).map(([name, value]) => ({ name, value })).filter(d => d.value > 0);
  const highRiskScans = scans.filter(s => s.risk === 'HIGH RISK').slice(0, 20);

  const navItems = [
    { id: 'overview', icon: <LayoutDashboard size={18}/>, label: 'Overview' },
    { id: 'alerts', icon: <ShieldAlert size={18}/>, label: 'Risk Alerts', badge: highRiskScans.length || null },
    { id: 'history', icon: <History size={18}/>, label: 'Scan History' },
    { id: 'analytics', icon: <BarChart3 size={18}/>, label: 'Analytics' },
  ];

  if (!token || !user) return <AuthScreen mode={authMode} setMode={m => { setAuthMode(m); setAuthError(''); }} form={authForm} setForm={setAuthForm} error={authError} busy={busy} onSubmit={submitAuth} onGoogleLogin={handleGoogleLogin}/>;

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? 'mobile-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={23}/></div>
          <div><strong>Cyber Guard</strong><small>THREAT INTELLIGENCE</small></div>
        </div>
        <div className="nav-label">WORKSPACE</div>
        <nav>
          {navItems.map(item => (
            <button key={item.id} className={page === item.id ? 'nav-item active' : 'nav-item'} onClick={() => { setPage(item.id); setMobileNav(false); }}>
              {item.icon} {item.label}
              {item.badge ? <span className="nav-badge">{item.badge}</span> : null}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <button className="nav-item ai-chat-trigger" onClick={() => { setChatOpen(true); setMobileNav(false); }}>
            <Bot size={18}/> AI Assistant <Sparkles size={13} className="sparkle-icon"/>
          </button>
          <div className="protection-card">
            <span className="live-dot"/>
            <div><strong>API connected</strong><small>AI scanner online</small></div>
          </div>
          <div className="profile">
            {user.avatarUrl
              ? <img src={user.avatarUrl} alt={user.name} className="avatar avatar-img" referrerPolicy="no-referrer"/>
              : <div className="avatar">{(user.name || 'U').slice(0, 1).toUpperCase()}</div>
            }
            <div className="profile-copy"><strong>{user.name}</strong><small>{user.email}</small></div>
            <button className="icon-button" title="Sign out" onClick={logout}><LogOut size={17}/></button>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <button className="icon-button mobile-menu" onClick={() => setMobileNav(!mobileNav)}><Menu size={20}/></button>
          <div><span className="breadcrumb">Workspace /</span> <strong>{navItems.find(n => n.id === page)?.label || page}</strong></div>
          <div className="top-actions">
            <span className="secure-label"><LockKeyhole size={14}/> Secure session</span>
            <button className="icon-button" title="Toggle theme" onClick={() => setDark(!dark)}>{dark ? <Sun size={18}/> : <Moon size={18}/>}</button>
            <button className="icon-button" title="Refresh data" onClick={refreshData}><RefreshCw size={17}/></button>
          </div>
        </header>

        <div className="content">
          {notice && <div className="notice"><AlertTriangle size={16}/>{notice}<button onClick={() => setNotice('')}>×</button></div>}

          {page === 'overview' && <OverviewPage user={user} stats={stats} pieData={pieData} scanType={scanType} setScanType={setScanType} scanInput={scanInput} setScanInput={setScanInput} scanBusy={scanBusy} scanError={setScanError} scanErrorMsg={scanError} runScan={runScan} latest={latest} setLatest={setLatest} refreshData={refreshData} deleteScan={deleteScan} setPage={setPage}/>}
          {page === 'alerts' && <AlertsPage scans={highRiskScans} deleteScan={deleteScan}/>}
          {page === 'history' && <HistoryPage scans={filteredScans} allCount={scans.length} search={search} setSearch={setSearch} riskFilter={riskFilter} setRiskFilter={setRiskFilter} typeFilter={typeFilter} setTypeFilter={setTypeFilter} deleteScan={deleteScan} clearHistory={clearHistory} exportCSV={exportCSV}/>}
          {page === 'analytics' && <AnalyticsPage stats={stats} pieData={pieData} typeData={typeData}/>}

          <footer><span>AI Cyber Guard <b>·</b> Full-stack security project</span><span><ShieldCheck size={14}/> Scan history scoped to your account</span></footer>
        </div>
      </main>

      {chatOpen && <AIChat onClose={() => setChatOpen(false)} request={request}/>}
    </div>
  );
}

/* ─────────────────────────────── OVERVIEW PAGE ─────────────────────────────── */
function OverviewPage({ user, stats, pieData, scanType, setScanType, scanInput, setScanInput, scanBusy, scanError, scanErrorMsg, runScan, latest, setLatest, refreshData, deleteScan, setPage }) {
  return (
    <>
      <section className="welcome-row">
        <div>
          <div className="eyebrow"><span className="live-dot"/> SECURITY OPERATIONS CENTER</div>
          <h1>Good to see you, {user.name.split(' ')[0]}.</h1>
          <p>Analyze suspicious content and monitor your threat landscape in real time.</p>
        </div>
        <button className="button button-outline" onClick={refreshData}><RefreshCw size={16}/> Refresh data</button>
      </section>

      <section className="stats-grid">
        <Stat icon={<Activity/>} label="Total scans" value={stats.total} hint="All saved analyses"/>
        <Stat icon={<CheckCircle2/>} label="Low indicators" value={stats.counts?.SAFE || 0} hint="No strong patterns found" tone="green"/>
        <Stat icon={<AlertTriangle/>} label="Suspicious" value={stats.counts?.SUSPICIOUS || 0} hint="Needs closer review" tone="yellow"/>
        <Stat icon={<ShieldAlert/>} label="High risk" value={stats.counts?.['HIGH RISK'] || 0} hint="Review immediately" tone="red"/>
      </section>

      <section className="workspace-grid">
        <div className="panel scanner-panel">
          <div className="panel-title">
            <div>
              <span className="eyebrow">THREAT ANALYSIS</span>
              <h2>Scan a potential threat</h2>
              <p>Heuristic analysis + Groq AI feedback on every scan.</p>
            </div>
            <span className="ai-chip"><Sparkles size={13}/> GROQ AI</span>
          </div>
          <div className="scan-tabs">
            <button className={scanType === 'URL' ? 'selected' : ''} onClick={() => { setScanType('URL'); scanError(''); }}><Link2 size={16}/> URL</button>
            <button className={scanType === 'MESSAGE' ? 'selected' : ''} onClick={() => { setScanType('MESSAGE'); scanError(''); }}><MessageSquareText size={16}/> Message</button>
            <button className={scanType === 'EMAIL' ? 'selected' : ''} onClick={() => { setScanType('EMAIL'); scanError(''); }}><Mail size={16}/> Email Headers</button>
          </div>
          <form onSubmit={runScan}>
            <label htmlFor="scanInput">
              {scanType === 'URL' ? 'Website URL' : scanType === 'MESSAGE' ? 'Suspicious message' : 'Raw email headers'}
            </label>
            {scanType === 'URL'
              ? <input id="scanInput" value={scanInput} onChange={e => setScanInput(e.target.value)} placeholder="https://example.com" autoComplete="url"/>
              : <textarea id="scanInput" value={scanInput} onChange={e => setScanInput(e.target.value)}
                  placeholder={scanType === 'EMAIL' ? 'Paste raw email headers here (Received:, SPF:, DKIM:, DMARC:…)' : 'Paste the message text here...'}
                  rows={scanType === 'EMAIL' ? 7 : 5}/>
            }
            <div className="input-foot">
              <span>{scanInput.length}/5000 characters</span>
              <span><Bot size={12}/> AI feedback included</span>
            </div>
            {scanErrorMsg && <div className="form-error">{scanErrorMsg}</div>}
            <button className="button button-primary scan-submit" disabled={scanBusy}>
              {scanBusy
                ? <><LoaderCircle className="spin" size={17}/> Analyzing with AI…</>
                : <><ShieldCheck size={17}/> Analyze {scanType === 'URL' ? 'URL' : scanType === 'MESSAGE' ? 'message' : 'headers'} <ArrowUpRight size={16}/></>
              }
            </button>
          </form>
          {latest && <ScanResult scan={latest} onDismiss={() => setLatest(null)}/>}
        </div>

        <div className="side-stack">
          <div className="panel chart-panel">
            <div className="panel-title">
              <div><h2>Risk distribution</h2><p>Your saved scan results</p></div>
              <span className="muted-tag">ALL TIME</span>
            </div>
            {pieData.length ? (
              <>
                <div className="chart-box">
                  <ResponsiveContainer width="100%" height={190}>
                    <PieChart>
                      <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={56} outerRadius={78} paddingAngle={4} stroke="none">
                        {pieData.map(d => <Cell key={d.name} fill={COLORS[d.name]}/>)}
                      </Pie>
                      <Tooltip contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: '10px', fontSize: '13px' }}/>
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="chart-center"><strong>{stats.total}</strong><small>SCANS</small></div>
                </div>
                <div className="legend">
                  {Object.entries(COLORS).map(([name, color]) => (
                    <div key={name}><span style={{ background: color }}/>{name}<strong>{stats.counts?.[name] || 0}</strong></div>
                  ))}
                </div>
              </>
            ) : <Empty icon={<Activity/>} title="No scan data yet" text="Run your first scan to see risk analytics."/>}
          </div>

          <div className="panel tips-panel">
            <div className="tip-icon"><Shield size={20}/></div>
            <div>
              <h3>Security best practice</h3>
              <p>Never share OTPs or passwords through a link in a message. Verify unexpected requests using a trusted, official channel.</p>
            </div>
          </div>
        </div>
      </section>

      <section className="panel recent-panel">
        <div className="panel-title">
          <div><h2>Recent activity</h2><p>Latest saved scans from your account</p></div>
          <button className="button button-quiet" onClick={() => setPage('history')}>View history <ArrowUpRight size={15}/></button>
        </div>
        <ScanTable scans={(stats.recent || []).slice(0, 5)} onDelete={deleteScan}/>
      </section>
    </>
  );
}

/* ─────────────────────────────── SCAN RESULT CARD ─────────────────────────────── */
function ScanResult({ scan, onDismiss }) {
  const [showAI, setShowAI] = useState(true);
  return (
    <div className={`result-card ${riskClass(scan.risk)}`}>
      <div className="result-top">
        <div>
          <span className="eyebrow">LATEST ANALYSIS</span>
          <h3>{scan.risk}</h3>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div className="score"><strong>{scan.score}</strong><small>/ 100</small></div>
          {onDismiss && <button className="icon-button" onClick={onDismiss} title="Dismiss"><X size={16}/></button>}
        </div>
      </div>
      <div className="score-track"><span style={{ width: `${scan.score}%` }}/></div>
      <p className="result-input">{scan.input}</p>
      <ul>{(scan.findings || []).map((f, i) => <li key={i}>{f}</li>)}</ul>
      <p className="recommendation"><strong>Heuristic recommendation:</strong> {scan.recommendation}</p>

      {scan.aiFeedback && (
        <div className="ai-feedback-block">
          <button className="ai-feedback-toggle" onClick={() => setShowAI(!showAI)}>
            <span><Bot size={14}/> <strong>Groq AI Analysis</strong></span>
            {showAI ? <ChevronUp size={15}/> : <ChevronDown size={15}/>}
          </button>
          {showAI && <div className="ai-feedback-content">{scan.aiFeedback}</div>}
        </div>
      )}
      {!scan.aiFeedback && (
        <div className="ai-feedback-block ai-feedback-missing">
          <Bot size={14}/> <span>Add <code>GROQ_API_KEY</code> to <code>server/.env</code> to enable AI feedback</span>
        </div>
      )}
      <small className="disclaimer">Heuristic result only; it does not guarantee a site or message is safe.</small>
    </div>
  );
}

/* ─────────────────────────────── ALERTS PAGE ─────────────────────────────── */
function AlertsPage({ scans, deleteScan }) {
  return (
    <section className="panel alerts-panel">
      <div className="panel-title">
        <div>
          <span className="eyebrow">PRIORITY ALERTS</span>
          <h1>Risk Alerts</h1>
          <p>All HIGH RISK scans from your account requiring immediate attention.</p>
        </div>
        <span className={`risk-badge high`}><i/>{scans.length} HIGH RISK</span>
      </div>
      {scans.length === 0
        ? <Empty icon={<ShieldCheck/>} title="No high-risk scans" text="Great news — you have no high-risk alerts. Keep scanning to stay safe."/>
        : <div className="alerts-list">
            {scans.map(scan => (
              <div key={scan._id} className="alert-item">
                <div className="alert-item-header">
                  <span className="risk-badge high"><i/> HIGH RISK</span>
                  <span className="score-cell"><strong>{scan.score}</strong><small>/100</small></span>
                  <span className="type-badge">{scan.type}</span>
                  <span className="date-cell"><Clock size={13}/> {new Date(scan.createdAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</span>
                  <button className="icon-button delete-btn" onClick={() => deleteScan(scan._id)}><Trash2 size={15}/></button>
                </div>
                <p className="alert-input">{scan.input}</p>
                <ul className="alert-findings">{(scan.findings || []).map((f, i) => <li key={i}><AlertTriangle size={12}/> {f}</li>)}</ul>
                {scan.aiFeedback && (
                  <details className="alert-ai">
                    <summary><Bot size={13}/> View Groq AI Analysis</summary>
                    <div className="ai-feedback-content">{scan.aiFeedback}</div>
                  </details>
                )}
              </div>
            ))}
          </div>
      }
    </section>
  );
}

/* ─────────────────────────────── HISTORY PAGE ─────────────────────────────── */
function HistoryPage({ scans, allCount, search, setSearch, riskFilter, setRiskFilter, typeFilter, setTypeFilter, deleteScan, clearHistory, exportCSV }) {
  return (
    <section className="panel history-panel">
      <div className="panel-title">
        <div>
          <span className="eyebrow">YOUR ACTIVITY</span>
          <h1>Scan history</h1>
          <p>Search, filter, and export your saved threat analyses.</p>
        </div>
        <button className="button button-outline" onClick={exportCSV}><Download size={16}/> Export CSV</button>
      </div>
      <div className="filter-row">
        <div className="search-box"><Search size={17}/><input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search scan inputs or findings…"/></div>
        <select value={riskFilter} onChange={e => setRiskFilter(e.target.value)}>
          <option value="ALL">All risk levels</option>
          <option>SAFE</option><option>SUSPICIOUS</option><option>HIGH RISK</option>
        </select>
        <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)}>
          <option value="ALL">All scan types</option>
          <option value="URL">URL</option><option value="MESSAGE">Message</option><option value="EMAIL">Email</option>
        </select>
        <button className="button button-danger-quiet" onClick={clearHistory}><Trash2 size={15}/> Clear all</button>
      </div>
      <p className="table-count">Showing {scans.length} of {allCount} records</p>
      <ScanTable scans={scans} onDelete={deleteScan} detailed/>
    </section>
  );
}

/* ─────────────────────────────── ANALYTICS PAGE ─────────────────────────────── */
function AnalyticsPage({ stats, pieData, typeData }) {
  const timeline = (stats.timeline || []).map(d => ({ date: d._id.slice(5), total: d.count, highRisk: d.highRisk }));
  return (
    <div className="analytics-page">
      <section className="welcome-row">
        <div>
          <div className="eyebrow"><TrendingUp size={15}/> THREAT ANALYTICS</div>
          <h1>Security Analytics</h1>
          <p>Visualize your threat landscape and scanning patterns over time.</p>
        </div>
      </section>

      <div className="analytics-grid">
        <div className="panel">
          <div className="panel-title"><div><h2>Scan activity (last 14 days)</h2><p>Daily scan volume and high-risk detections</p></div></div>
          {timeline.length ? (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={timeline} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)"/>
                <XAxis dataKey="date" tick={{ fontSize: 11, fill: 'var(--text-muted)' }}/>
                <YAxis tick={{ fontSize: 11, fill: 'var(--text-muted)' }} allowDecimals={false}/>
                <Tooltip contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: '10px', fontSize: '13px' }}/>
                <Legend wrapperStyle={{ fontSize: '12px' }}/>
                <Bar dataKey="total" fill="#818cf8" radius={[4, 4, 0, 0]} name="Total scans"/>
                <Bar dataKey="highRisk" fill="#fb7185" radius={[4, 4, 0, 0]} name="High risk"/>
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty icon={<BarChart3/>} title="Not enough data" text="Run scans to populate the timeline chart."/>}
        </div>

        <div className="panel">
          <div className="panel-title"><div><h2>Risk breakdown</h2><p>Distribution by risk level</p></div></div>
          {pieData.length ? (
            <>
              <ResponsiveContainer width="100%" height={200}>
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={78} paddingAngle={4} stroke="none">
                    {pieData.map(d => <Cell key={d.name} fill={COLORS[d.name]}/>)}
                  </Pie>
                  <Tooltip contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: '10px', fontSize: '13px' }}/>
                </PieChart>
              </ResponsiveContainer>
              <div className="legend">
                {Object.entries(COLORS).map(([name, color]) => (
                  <div key={name}><span style={{ background: color }}/>{name}<strong>{stats.counts?.[name] || 0}</strong></div>
                ))}
              </div>
            </>
          ) : <Empty icon={<Activity/>} title="No data yet" text="Run your first scan to see analytics."/>}
        </div>

        <div className="panel">
          <div className="panel-title"><div><h2>Scan types</h2><p>Breakdown by input type</p></div></div>
          {typeData.length ? (
            <>
              <ResponsiveContainer width="100%" height={200}>
                <PieChart>
                  <Pie data={typeData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={78} paddingAngle={4} stroke="none">
                    {typeData.map(d => <Cell key={d.name} fill={TYPE_COLORS[d.name] || '#818cf8'}/>)}
                  </Pie>
                  <Tooltip contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: '10px', fontSize: '13px' }}/>
                </PieChart>
              </ResponsiveContainer>
              <div className="legend">
                {Object.entries(TYPE_COLORS).map(([name, color]) => (
                  <div key={name}><span style={{ background: color }}/>{name}<strong>{stats.typeCounts?.[name] || 0}</strong></div>
                ))}
              </div>
            </>
          ) : <Empty icon={<Filter/>} title="No data yet" text="Scans will appear here once recorded."/>}
        </div>

        <div className="panel analytics-summary">
          <div className="panel-title"><div><h2>Summary stats</h2><p>Your account at a glance</p></div></div>
          <div className="summary-grid">
            <div className="summary-item"><Zap size={20}/><strong>{stats.total}</strong><small>Total Scans</small></div>
            <div className="summary-item safe"><CheckCircle2 size={20}/><strong>{stats.counts?.SAFE || 0}</strong><small>Safe</small></div>
            <div className="summary-item suspicious"><AlertTriangle size={20}/><strong>{stats.counts?.SUSPICIOUS || 0}</strong><small>Suspicious</small></div>
            <div className="summary-item danger"><XCircle size={20}/><strong>{stats.counts?.['HIGH RISK'] || 0}</strong><small>High Risk</small></div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ─────────────────────────────── AI CHAT ─────────────────────────────── */
function AIChat({ onClose, request }) {
  const [messages, setMessages] = useState([
    { role: 'assistant', content: "Hi! I'm **CyberGuard AI**, powered by Groq. Ask me anything about cybersecurity — phishing, malware, scams, safe browsing, or anything threat-related!" }
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const bottomRef = useRef(null);

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages]);

  async function sendMessage(e) {
    e.preventDefault();
    if (!input.trim() || busy) return;
    const userMsg = { role: 'user', content: input.trim() };
    setMessages(prev => [...prev, userMsg]);
    setInput(''); setBusy(true); setError('');
    try {
      const apiMessages = [...messages, userMsg].filter(m => m.role !== 'system').map(m => ({ role: m.role, content: m.content }));
      const data = await request('/chat', { method: 'POST', body: JSON.stringify({ messages: apiMessages.filter(m => ['user','assistant'].includes(m.role)) }) });
      setMessages(prev => [...prev, { role: 'assistant', content: data.reply }]);
    } catch (e) {
      setError(e.message);
      setMessages(prev => [...prev, { role: 'assistant', content: `⚠️ ${e.message}` }]);
    } finally { setBusy(false); }
  }

  const quickQuestions = [
    "How do I spot a phishing email?",
    "What makes a URL suspicious?",
    "How do SPF and DKIM work?",
    "What should I do if I clicked a scam link?"
  ];

  return (
    <div className="chat-overlay">
      <div className="chat-panel">
        <div className="chat-header">
          <div className="chat-header-info">
            <div className="chat-avatar"><Bot size={18}/></div>
            <div>
              <strong>CyberGuard AI</strong>
              <small><span className="live-dot"/> Powered by Groq</small>
            </div>
          </div>
          <button className="icon-button" onClick={onClose}><X size={18}/></button>
        </div>

        <div className="chat-messages">
          {messages.map((msg, i) => (
            <div key={i} className={`chat-msg ${msg.role}`}>
              {msg.role === 'assistant' && <div className="chat-msg-avatar"><Bot size={14}/></div>}
              <div className="chat-bubble">
                <MarkdownText text={msg.content}/>
              </div>
            </div>
          ))}
          {busy && (
            <div className="chat-msg assistant">
              <div className="chat-msg-avatar"><Bot size={14}/></div>
              <div className="chat-bubble typing"><span/><span/><span/></div>
            </div>
          )}
          <div ref={bottomRef}/>
        </div>

        {messages.length === 1 && (
          <div className="quick-questions">
            {quickQuestions.map((q, i) => (
              <button key={i} onClick={() => setInput(q)} className="quick-q">{q}</button>
            ))}
          </div>
        )}

        <form className="chat-input-row" onSubmit={sendMessage}>
          <input value={input} onChange={e => setInput(e.target.value)} placeholder="Ask about cybersecurity…" disabled={busy}/>
          <button type="submit" className="button button-primary chat-send" disabled={busy || !input.trim()}>
            {busy ? <LoaderCircle size={16} className="spin"/> : <Send size={16}/>}
          </button>
        </form>
      </div>
    </div>
  );
}

/* Simple markdown renderer for bold and line breaks */
function MarkdownText({ text }) {
  const lines = String(text).split('\n');
  return (
    <div className="md-text">
      {lines.map((line, i) => {
        const parts = line.split(/\*\*(.*?)\*\*/g);
        return (
          <React.Fragment key={i}>
            {parts.map((p, j) => j % 2 === 1 ? <strong key={j}>{p}</strong> : p)}
            {i < lines.length - 1 && <br/>}
          </React.Fragment>
        );
      })}
    </div>
  );
}

/* ─────────────────────────────── SHARED COMPONENTS ─────────────────────────────── */
function riskClass(risk) { return risk === 'HIGH RISK' ? 'high' : risk === 'SUSPICIOUS' ? 'suspicious' : 'safe'; }
function Stat({ icon, label, value, hint, tone }) {
  return (
    <div className="stat-card">
      <div className={`stat-icon ${tone || ''}`}>{icon}</div>
      <div className="stat-main"><span>{label}</span><strong>{value}</strong><small>{hint}</small></div>
    </div>
  );
}
function Empty({ icon, title, text }) {
  return <div className="empty-state"><div>{icon}</div><strong>{title}</strong><p>{text}</p></div>;
}

function ScanTable({ scans, onDelete, detailed = false }) {
  const [expanded, setExpanded] = useState(null);
  if (!scans.length) return <Empty icon={<History/>} title="Nothing to show yet" text="Your scans will appear here after you analyze a URL or message."/>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>SCAN INPUT</th><th>TYPE</th><th>RISK LEVEL</th><th>SCORE</th><th>DATE</th><th></th>
          </tr>
        </thead>
        <tbody>
          {scans.map(s => (
            <React.Fragment key={s._id}>
              <tr className={expanded === s._id ? 'row-expanded' : ''} onClick={() => setExpanded(expanded === s._id ? null : s._id)} style={{ cursor: 'pointer' }}>
                <td>
                  <div className="input-cell">
                    <span className="type-icon">{s.type === 'URL' ? <Link2 size={15}/> : s.type === 'EMAIL' ? <Mail size={15}/> : <MessageSquareText size={15}/>}</span>
                    <span title={s.input}>{s.input}</span>
                  </div>
                  {detailed && <small className="findings-preview">{(s.findings || []).slice(0, 2).join(' · ')}</small>}
                </td>
                <td><span className="type-badge" style={{ background: TYPE_COLORS[s.type] + '22', color: TYPE_COLORS[s.type] }}>{s.type}</span></td>
                <td><span className={`risk-badge ${riskClass(s.risk)}`}><i/>{s.risk}</span></td>
                <td><strong className="score-cell">{s.score}<small>/100</small></strong></td>
                <td className="date-cell">{new Date(s.createdAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</td>
                <td><button className="icon-button delete-btn" title="Delete scan" onClick={ev => { ev.stopPropagation(); onDelete(s._id); }}><Trash2 size={15}/></button></td>
              </tr>
              {expanded === s._id && (
                <tr className="detail-row">
                  <td colSpan={6}>
                    <div className="detail-content">
                      <div className="detail-section">
                        <strong>Findings</strong>
                        <ul>{(s.findings || []).map((f, i) => <li key={i}>{f}</li>)}</ul>
                      </div>
                      <div className="detail-section">
                        <strong>Recommendation</strong>
                        <p>{s.recommendation}</p>
                      </div>
                      {s.aiFeedback && (
                        <div className="detail-section ai-section">
                          <strong><Bot size={13}/> Groq AI Analysis</strong>
                          <div className="ai-feedback-content"><MarkdownText text={s.aiFeedback}/></div>
                        </div>
                      )}
                    </div>
                  </td>
                </tr>
              )}
            </React.Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ─────────────────────────────── AUTH SCREEN ─────────────────────────────── */
function AuthScreen({ mode, setMode, form, setForm, error, busy, onSubmit, onGoogleLogin }) {
  const [showPassword, setShowPassword] = useState(false);
  const isPasswordMode = mode === 'login' || mode === 'register' || mode === 'reset';
  const title = mode === 'login' ? 'Welcome back' : mode === 'register' ? 'Create your workspace' : mode === 'forgot' ? 'Forgot password?' : 'Set a new password';
  const subtitle = mode === 'login' ? 'Sign in to access your threat analysis dashboard.' : mode === 'register' ? 'Create an account to securely save your scan history.' : mode === 'forgot' ? 'Enter your account email and we will send a secure reset link.' : 'Choose a new password for your account.';
  return (
    <div className="auth-page">
      <div className="auth-art">
        <div className="auth-brand"><div className="brand-mark"><ShieldCheck size={23}/></div><strong>Cyber Guard</strong></div>
        <div className="art-content">
          <div className="orb orb-one"/><div className="orb orb-two"/>
          <div className="shield-illustration"><ShieldCheck size={76}/><span className="orbit orbit-a"/><span className="orbit orbit-b"/></div>
          <span className="art-tag tag-one"><Activity size={14}/> Threat monitoring</span>
          <span className="art-tag tag-two"><LockKeyhole size={14}/> Protected workspace</span>
          <span className="art-tag tag-three"><Sparkles size={14}/> Groq AI powered</span>
          <h1>See threats.<br/>Make smarter decisions.</h1>
          <p>Analyze suspicious links, messages, and email headers with heuristics + Groq AI feedback.</p>
        </div>
        <div className="auth-foot">BUILT FOR A SAFER DIGITAL WORLD</div>
      </div>
      <div className="auth-main"><div className="auth-form-wrap">
        <div className="mobile-auth-brand"><div className="brand-mark"><ShieldCheck size={23}/></div><strong>Cyber Guard</strong></div>
        <span className="eyebrow">SECURITY OPERATIONS</span><h2>{title}</h2><p className="auth-subtitle">{subtitle}</p>
        {(mode === 'login' || mode === 'register') && <><GoogleSignInButton onCredential={onGoogleLogin} mode={mode} busy={busy}/><div className="auth-divider"><span>or continue with email</span></div></>}
        <form onSubmit={onSubmit} className="auth-form">
          {mode === 'register' && <><label htmlFor="name">Full name</label><input id="name" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} placeholder="Your name" required minLength={2} maxLength={80}/></>}
          {mode !== 'reset' && <><label htmlFor="email">Email address</label><input id="email" type="email" autoComplete="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} placeholder="you@example.com" required/></>}
          {isPasswordMode && <><label htmlFor="password">{mode === 'reset' ? 'New password' : 'Password'}</label><div className="password-field"><input id="password" type={showPassword ? 'text' : 'password'} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} placeholder="At least 8 characters" required minLength={8}/><button type="button" className="icon-button" onClick={() => setShowPassword(!showPassword)} aria-label="Toggle password visibility">{showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}</button></div></>}
          {mode === 'login' && <div style={{textAlign:'right',marginTop:-5}}><button type="button" className="auth-link" onClick={() => setMode('forgot')}>Forgot password?</button></div>}
          {error && <div className="form-error"><XCircle size={15}/>{error}</div>}
          <button className="button button-primary auth-submit" disabled={busy}>{busy ? <><LoaderCircle size={17} className="spin"/> Please wait…</> : mode === 'login' ? 'Sign in securely' : mode === 'register' ? 'Create account' : mode === 'forgot' ? 'Send reset link' : 'Update password'} <ArrowUpRight size={16}/></button>
        </form>
        <p className="auth-switch">{mode === 'login' ? "Don't have an account?" : mode === 'register' ? 'Already registered?' : 'Remembered your password?'} <button onClick={() => setMode(mode === 'register' || mode === 'forgot' || mode === 'reset' ? 'login' : 'register')}>{mode === 'login' ? 'Create account' : 'Sign in'}</button></p>
        <div className="auth-note"><LockKeyhole size={14}/> Passwords are hashed on the server. Reset links expire after 15 minutes.</div>
        <p className="auth-disclaimer">This project uses heuristic + Groq AI threat detection. Results are informational and do not guarantee safety.</p>
      </div></div>
    </div>
  );
}

/* ─────────────────────────────── GOOGLE SIGN-IN BUTTON ─────────────────────────────── */
const GOOGLE_CLIENT_ID = import.meta.env.VITE_GOOGLE_CLIENT_ID || '';
const GOOGLE_CONFIGURED = GOOGLE_CLIENT_ID && !GOOGLE_CLIENT_ID.includes('your_google_client_id');

function GoogleSignInButton({ onCredential, mode, busy }) {
  const btnRef = useRef(null);
  const [gReady, setGReady] = useState(false);

  useEffect(() => {
    if (!GOOGLE_CONFIGURED) return;
    let cancelled = false;
    const initialize = () => {
      if (cancelled || !window.google?.accounts?.id) return false;
      window.google.accounts.id.initialize({
        client_id: GOOGLE_CLIENT_ID,
        callback: ({ credential }) => {
          if (credential) onCredential(credential);
        },
      });
      setGReady(true);
      return true;
    };

    if (initialize()) return () => { cancelled = true; };
    let script = document.querySelector('script[data-google-identity]');
    if (!script) {
      script = document.createElement('script');
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.defer = true;
      script.dataset.googleIdentity = 'true';
      document.head.appendChild(script);
    }
    const onLoad = () => initialize();
    script.addEventListener('load', onLoad);
    const timer = setInterval(() => { if (initialize()) clearInterval(timer); }, 250);
    return () => {
      cancelled = true;
      clearInterval(timer);
      script.removeEventListener('load', onLoad);
    };
  }, [onCredential]);

  useEffect(() => {
    if (!gReady || !btnRef.current || !window.google?.accounts?.id) return;
    btnRef.current.innerHTML = '';
    window.google.accounts.id.renderButton(btnRef.current, {
      type: 'standard', theme: 'filled_black', size: 'large',
      width: Math.max(220, btnRef.current.offsetWidth || 320),
      text: mode === 'login' ? 'signin_with' : 'signup_with',
      shape: 'rectangular', logo_alignment: 'left',
    });
  }, [gReady, mode]);

  if (!GOOGLE_CONFIGURED) {
    return (
      <div className="google-btn-wrap">
        <div className="google-btn-unconfigured" title="Add VITE_GOOGLE_CLIENT_ID to client/.env to enable Google login">
          <svg width="18" height="18" viewBox="0 0 18 18" xmlns="http://www.w3.org/2000/svg">
            <path d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.717v2.258h2.908c1.702-1.567 2.684-3.874 2.684-6.615z" fill="#4285F4"/>
            <path d="M9 18c2.43 0 4.467-.806 5.956-2.184l-2.908-2.258c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 0 0 9 18z" fill="#34A853"/>
            <path d="M3.964 10.707A5.41 5.41 0 0 1 3.682 9c0-.593.102-1.17.282-1.707V4.961H.957A8.996 8.996 0 0 0 0 9c0 1.452.348 2.827.957 4.039l3.007-2.332z" fill="#FBBC05"/>
            <path d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 0 0 .957 4.961L3.964 6.293C4.672 4.166 6.656 3.58 9 3.58z" fill="#EA4335"/>
          </svg>
          <span>Google login not configured</span>
        </div>
      </div>
    );
  }

  return (
    <div className="google-btn-wrap">
      {!gReady && (
        <div className="google-btn-loading">
          <LoaderCircle size={16} className="spin"/> Loading Google sign-in…
        </div>
      )}
      <div ref={btnRef} className={gReady ? 'google-gsi-container' : 'google-gsi-container hidden'}/>
    </div>
  );
}

createRoot(document.getElementById('root')).render(<App/>);
