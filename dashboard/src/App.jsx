import React, { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import { 
  Shield, Users, Activity, Cpu, Clock, 
  RefreshCw, Terminal, AlertCircle, Maximize2, 
  X, Database, Lock, Globe
} from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import './App.css';

const API_BASE = 'http://127.0.0.1:8000';

function App() {
  const [stats, setStats] = useState({ 
    user_count: 0, 
    pending_messages: 0, 
    total_traffic: 0,
    algorithms: [],
    uptime_seconds: 0,
    security_status: 'Initializing...'
  });
  const [users, setUsers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [isOnline, setIsOnline] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastUpdated, setLastUpdated] = useState(new Date());
  const [selectedLog, setSelectedLog] = useState(null);

  const fetchData = useCallback(async () => {
    try {
      const [statsRes, usersRes, logsRes] = await Promise.all([
        axios.get(`${API_BASE}/stats`),
        axios.get(`${API_BASE}/users`),
        axios.get(`${API_BASE}/logs`)
      ]);
      setStats(statsRes.data);
      setUsers(usersRes.data);
      setLogs(logsRes.data);
      setIsOnline(true);
      setLastUpdated(new Date());
    } catch (err) {
      console.error("Failed to fetch data:", err);
      setIsOnline(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    let interval;
    if (autoRefresh) {
      interval = setInterval(fetchData, 3000);
    }
    return () => clearInterval(interval);
  }, [autoRefresh, fetchData]);

  const formatUptime = (seconds) => {
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    return `${h}h ${m}m ${s}s`;
  };

  return (
    <div className="dashboard">
      <header>
        <div className="logo-container">
          <div className="logo">
            <Shield size={36} strokeWidth={2.5} />
            SECURE MESSAGING PRO
          </div>
        </div>
        
        <div className="header-actions">
          <div className={`server-status ${isOnline ? '' : 'offline'}`}>
            <div className="pulse"></div>
            {isOnline ? 'NETWORK ACTIVE' : 'NETWORK OFFLINE'}
          </div>
          
          <button 
            className={`icon-btn ${autoRefresh ? 'active' : ''}`} 
            onClick={() => setAutoRefresh(!autoRefresh)}
            title="Auto Refresh Toggle"
          >
            <Activity size={20} />
          </button>
          
          <button className="icon-btn" onClick={fetchData} title="Manual Refresh">
            <RefreshCw size={20} />
          </button>
        </div>
      </header>

      {!isOnline && (
        <motion.div 
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
          className="card" 
          style={{ 
            gridColumn: 'span 12', 
            background: 'rgba(239, 68, 68, 0.1)', 
            borderColor: 'var(--error)',
            marginBottom: '2rem',
            display: 'flex',
            alignItems: 'center',
            gap: '1rem',
            color: 'var(--error)'
          }}
        >
          <AlertCircle size={24} />
          <div>
            <strong>API Connection Error:</strong> Dashboard is unable to reach the security core at {API_BASE}. 
            Please ensure the API server is running.
          </div>
        </motion.div>
      )}

      <div className="grid">
        {/* Stats Row */}
        <motion.div 
          className="card stats-card"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
        >
          <h3><Users size={18} /> Nodes</h3>
          <div className="stat-value">{stats.user_count}</div>
          <div className="stat-label">Verified certificates on grid</div>
        </motion.div>

        <motion.div 
          className="card stats-card"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
        >
          <h3><Lock size={18} /> Queue</h3>
          <div className="stat-value">{stats.pending_messages}</div>
          <div className="stat-label">Encrypted packets in transit</div>
        </motion.div>

        <motion.div 
          className="card stats-card"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2 }}
        >
          <h3><Database size={18} /> Traffic</h3>
          <div className="stat-value">{stats.total_traffic}</div>
          <div className="stat-label">Total historical events</div>
        </motion.div>

        <motion.div 
          className="card stats-card"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.3 }}
        >
          <h3><Clock size={18} /> Uptime</h3>
          <div className="stat-value" style={{ fontSize: '1.5rem', marginTop: '1rem' }}>
            {formatUptime(stats.uptime_seconds)}
          </div>
          <div className="stat-label">Current session length</div>
        </motion.div>

        {/* Live Traffic */}
        <motion.div 
          className="card traffic-card"
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ delay: 0.4 }}
        >
          <h3>
            <div className="traffic-header">
              <span style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Terminal size={18} /> Live Traffic (Encrypted)
              </span>
              <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                LAST SYNC: {lastUpdated.toLocaleTimeString()}
              </span>
            </div>
          </h3>
          
          <div className="traffic-list">
            <AnimatePresence>
              {logs.length > 0 ? logs.map((log) => (
                <motion.div 
                  key={log.id} 
                  className="traffic-item"
                  initial={{ opacity: 0, x: -20 }}
                  animate={{ opacity: 1, x: 0 }}
                  onClick={() => setSelectedLog(log)}
                >
                  <div className="traffic-meta">
                    <div className="traffic-info">
                      <span className="traffic-users">{log.from_user} → {log.to_user}</span>
                    </div>
                    <span className="traffic-type">{log.msg_type.toUpperCase()}</span>
                  </div>
                  
                  <div className="ciphertext-box">
                    {log.content.substring(0, 120)}...
                  </div>
                  
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                    <span>ID: #{log.id}</span>
                    <span>{new Date(log.timestamp).toLocaleTimeString()}</span>
                  </div>
                </motion.div>
              )) : (
                <div style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '4rem' }}>
                  <Globe size={48} style={{ opacity: 0.2, marginBottom: '1rem' }} />
                  <p>Waiting for secure network activity...</p>
                </div>
              )}
            </AnimatePresence>
          </div>
        </motion.div>

        {/* User Registry */}
        <motion.div 
          className="card users-card"
          initial={{ opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.5 }}
        >
          <h3><Users size={18} /> Node Registry</h3>
          <div className="user-list">
            {users.map((user, i) => (
              <div key={i} className="user-item">
                <div className="user-avatar">
                  {user.username[0].toUpperCase()}
                </div>
                <div className="user-info">
                  <div className="user-name">{user.username}</div>
                  <div className="user-time">Active {new Date(user.last_seen).toLocaleTimeString()}</div>
                </div>
              </div>
            ))}
            {users.length === 0 && (
              <div style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)' }}>
                No active nodes found
              </div>
            )}
          </div>
        </motion.div>

        {/* Security Stack */}
        <motion.div 
          className="card engine-card"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.6 }}
        >
          <h3><Shield size={18} /> Security Core</h3>
          <div style={{ marginBottom: '1.5rem' }}>
            <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>STATUS</div>
            <div style={{ color: 'var(--accent-primary)', fontWeight: 700, fontSize: '1.2rem' }}>
              {stats.security_status || 'ACTIVE'}
            </div>
          </div>
          
          <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>PRIMITIVES</div>
          <div className="engine-badges">
            {stats.algorithms.map((alg, i) => (
              <span key={i} className="badge active">{alg}</span>
            ))}
            <span className="badge">E2EE</span>
            <span className="badge">TLS</span>
          </div>
        </motion.div>
      </div>

      {/* Detail Modal */}
      <AnimatePresence>
        {selectedLog && (
          <div className="modal-overlay" onClick={() => setSelectedLog(null)}>
            <motion.div 
              className="modal-content"
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.9, opacity: 0 }}
              onClick={(e) => e.stopPropagation()}
            >
              <button className="modal-close" onClick={() => setSelectedLog(null)}>
                <X size={24} />
              </button>
              
              <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <Terminal color="var(--accent-primary)" /> Packet Inspection
              </h2>
              
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '2rem', marginBottom: '2rem' }}>
                <div>
                  <label style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>FROM</label>
                  <div style={{ fontSize: '1.2rem', fontWeight: 600 }}>{selectedLog.from_user}</div>
                </div>
                <div>
                  <label style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>TO</label>
                  <div style={{ fontSize: '1.2rem', fontWeight: 600 }}>{selectedLog.to_user}</div>
                </div>
                <div>
                  <label style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>TYPE</label>
                  <div>{selectedLog.msg_type.toUpperCase()}</div>
                </div>
                <div>
                  <label style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>TIMESTAMP</label>
                  <div>{new Date(selectedLog.timestamp).toLocaleString()}</div>
                </div>
              </div>
              
              <label style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>ENCRYPTED PAYLOAD</label>
              <div className="ciphertext-box" style={{ maxHeight: '300px', overflowY: 'auto', marginTop: '0.5rem' }}>
                {selectedLog.content}
              </div>
              
              <div style={{ marginTop: '2rem', fontSize: '0.8rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Lock size={14} /> This data is end-to-end encrypted. The server cannot read the original message.
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      <footer style={{ marginTop: '4rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
        <p>SECURE MESSAGING PRO v2.1.0 — NETWORK SECURITY ANALYSIS TOOL</p>
        <p style={{ marginTop: '0.5rem', opacity: 0.5 }}>Developed for CA Model Making Activity</p>
      </footer>
    </div>
  );
}

export default App;
