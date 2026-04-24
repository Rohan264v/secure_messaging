"""
Secure Messaging Server - End-to-End Encrypted Chat
CA Model Making Activity - Network Security
"""

import socket
import threading
import sqlite3
import os
import json
import base64
import logging
from datetime import datetime

# ─── Logging Setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("Server")

# ─── Config ───────────────────────────────────────────────────────────────────
HOST = "127.0.0.1"
PORT = 9999
DB_PATH = os.path.join(os.path.dirname(__file__), "defensive.db")

# ─── Database ─────────────────────────────────────────────────────────────────
def init_db():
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
    log.info("Database initialized: defensive.db")

def db_connect():
    return sqlite3.connect(DB_PATH)

# ─── Request Handlers ─────────────────────────────────────────────────────────
def handle_register(data):
    username = data["username"]
    public_key = data["public_key"]
    conn = db_connect()
    c = conn.cursor()
    c.execute("SELECT username FROM clients WHERE username=?", (username,))
    if c.fetchone():
        conn.close()
        return {"status": "error", "message": "Username already exists"}
    c.execute(
        "INSERT INTO clients (username, public_key, last_seen) VALUES (?,?,?)",
        (username, public_key, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    log.info(f"Registered new user: {username}")
    return {"status": "ok", "message": f"User '{username}' registered successfully"}

def handle_get_users(data):
    conn = db_connect()
    c = conn.cursor()
    c.execute("SELECT username, last_seen FROM clients")
    users = [{"username": r[0], "last_seen": r[1]} for r in c.fetchall()]
    conn.close()
    return {"status": "ok", "users": users}

def handle_get_public_key(data):
    target = data["target"]
    conn = db_connect()
    c = conn.cursor()
    c.execute("SELECT public_key FROM clients WHERE username=?", (target,))
    row = c.fetchone()
    conn.close()
    if not row:
        return {"status": "error", "message": f"User '{target}' not found"}
    return {"status": "ok", "username": target, "public_key": row[0]}

def handle_send_message(data):
    to_user   = data["to"]
    from_user = data["from"]
    msg_type  = data["type"]     # "text", "sym_key_request", "sym_key", "file"
    content   = data["content"]  # always encrypted (base64 encoded)

    conn = db_connect()
    c = conn.cursor()
    # Verify recipient exists
    c.execute("SELECT username FROM clients WHERE username=?", (to_user,))
    if not c.fetchone():
        conn.close()
        return {"status": "error", "message": f"Recipient '{to_user}' not found"}
    c.execute(
        "INSERT INTO messages (to_user, from_user, msg_type, content, timestamp) VALUES (?,?,?,?,?)",
        (to_user, from_user, msg_type, content, datetime.now().isoformat())
    )
    # Log for Dashboard (persistent)
    c.execute(
        "INSERT INTO traffic_logs (to_user, from_user, msg_type, content, timestamp) VALUES (?,?,?,?,?)",
        (to_user, from_user, msg_type, content, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    log.info(f"[{msg_type}] {from_user} -> {to_user} (encrypted, server cannot read)")
    return {"status": "ok", "message": "Message stored for delivery"}

def handle_get_messages(data):
    username = data["username"]
    conn = db_connect()
    c = conn.cursor()
    c.execute(
        "SELECT id, from_user, msg_type, content, timestamp FROM messages WHERE to_user=? ORDER BY id",
        (username,)
    )
    rows = c.fetchall()
    # Delete delivered messages
    ids = [r[0] for r in rows]
    if ids:
        c.execute(f"DELETE FROM messages WHERE id IN ({','.join('?'*len(ids))})", ids)
    # Update last_seen
    c.execute("UPDATE clients SET last_seen=? WHERE username=?",
              (datetime.now().isoformat(), username))
    conn.commit()
    conn.close()
    messages = [
        {"id": r[0], "from": r[1], "type": r[2], "content": r[3], "timestamp": r[4]}
        for r in rows
    ]
    log.info(f"Delivered {len(messages)} message(s) to {username}")
    return {"status": "ok", "messages": messages}

HANDLERS = {
    "register":      handle_register,
    "get_users":     handle_get_users,
    "get_public_key": handle_get_public_key,
    "send_message":  handle_send_message,
    "get_messages":  handle_get_messages,
}

# ─── Client Thread ─────────────────────────────────────────────────────────────
def handle_client(conn, addr):
    log.info(f"Connection from {addr}")
    try:
        raw = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            raw += chunk
            if raw.endswith(b"\n"):
                break
        if not raw:
            return
        request = json.loads(raw.decode())
        action = request.get("action")
        handler = HANDLERS.get(action)
        if handler:
            response = handler(request)
        else:
            response = {"status": "error", "message": f"Unknown action: {action}"}
        conn.sendall((json.dumps(response) + "\n").encode())
    except Exception as e:
        log.error(f"Error handling {addr}: {e}")
        try:
            conn.sendall((json.dumps({"status": "error", "message": str(e)}) + "\n").encode())
        except:
            pass
    finally:
        conn.close()

# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    init_db()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(10)
    log.info(f"Secure Messaging Server running on {HOST}:{PORT}")
    log.info("Server CANNOT decrypt messages — end-to-end encryption active")
    log.info("Waiting for connections...\n")
    try:
        while True:
            conn, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        log.info("Server shutting down.")
    finally:
        server.close()

if __name__ == "__main__":
    main()
