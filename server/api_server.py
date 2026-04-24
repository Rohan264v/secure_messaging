import sqlite3
import os
import time
from datetime import datetime
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Secure Messaging API")

# Enable CORS for the React dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = os.path.join(os.path.dirname(__file__), "defensive.db")
START_TIME = time.time()

def init_db():
    """Ensure database and tables exist so the API doesn't crash on first run."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            username TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            last_seen TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            to_user TEXT NOT NULL,
            from_user TEXT NOT NULL,
            msg_type TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS traffic_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            to_user TEXT NOT NULL,
            from_user TEXT NOT NULL,
            msg_type TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

# Initialize DB on startup
init_db()

def get_db_connection():
    if not os.path.exists(DB_PATH):
        init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.get("/")
def read_root():
    return {
        "status": "online", 
        "message": "Secure Messaging API is running",
        "version": "2.1.0"
    }

@app.get("/health")
def health_check():
    try:
        conn = get_db_connection()
        conn.execute("SELECT 1")
        conn.close()
        return {"status": "healthy", "database": "connected"}
    except Exception as e:
        return {"status": "unhealthy", "error": str(e)}

@app.get("/stats")
def get_stats():
    try:
        conn = get_db_connection()
        c = conn.cursor()
        
        # Get user count
        c.execute("SELECT COUNT(*) FROM clients")
        user_count = c.fetchone()[0]
        
        # Get pending messages
        c.execute("SELECT COUNT(*) FROM messages")
        pending_messages = c.fetchone()[0]
        
        # Get total traffic count
        c.execute("SELECT COUNT(*) FROM traffic_logs")
        total_traffic = c.fetchone()[0]
        
        conn.close()
        
        uptime_seconds = int(time.time() - START_TIME)
        
        return {
            "user_count": user_count,
            "pending_messages": pending_messages,
            "total_traffic": total_traffic,
            "server_time": datetime.now().isoformat(),
            "uptime_seconds": uptime_seconds,
            "algorithms": ["RSA-2048", "AES-256-CBC", "FNV-1a (C++)"],
            "security_status": "Active"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/users")
def get_users():
    try:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT username, last_seen FROM clients ORDER BY last_seen DESC")
        users = [dict(row) for row in c.fetchall()]
        conn.close()
        return users
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/logs")
def get_logs():
    """Returns the last 20 traffic events from the persistent log"""
    try:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT id, from_user, to_user, msg_type, content, timestamp FROM traffic_logs ORDER BY id DESC LIMIT 20")
        logs = [dict(row) for row in c.fetchall()]
        conn.close()
        return logs
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    print("[INFO] Starting Secure Messaging API Server...")
    uvicorn.run(app, host="127.0.0.1", port=8000)
