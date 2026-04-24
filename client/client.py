"""
Secure Messaging Client — End-to-End Encrypted Chat
CA Model Making Activity — Network Security
"""

import socket
import json
import os
import sys

# Add parent directory so we can import encryption
sys.path.insert(0, os.path.dirname(__file__))
from encryption import (
    generate_rsa_keypair, serialize_public_key,
    encrypt_message, decrypt_message
)

# ─── Config ───────────────────────────────────────────────────────────────────
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999
KEYS_DIR = os.path.join(os.path.dirname(__file__), "keys")

# ─── Networking ───────────────────────────────────────────────────────────────
def send_request(action: str, data: dict) -> dict:
    """Send a JSON request to the server and return the response."""
    data["action"] = action
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        s.sendall((json.dumps(data) + "\n").encode())
        raw = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw += chunk
            if raw.endswith(b"\n"):
                break
    return json.loads(raw.decode())

# ─── Key Storage ──────────────────────────────────────────────────────────────
def save_private_key(username, private_key):
    os.makedirs(KEYS_DIR, exist_ok=True)
    from cryptography.hazmat.primitives import serialization
    path = os.path.join(KEYS_DIR, f"{username}_private.pem")
    with open(path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

def load_private_key(username):
    from cryptography.hazmat.primitives import serialization
    path = os.path.join(KEYS_DIR, f"{username}_private.pem")
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

# ─── Session ──────────────────────────────────────────────────────────────────
class Client:
    def __init__(self):
        self.username = None
        self.private_key = None
        self.sym_keys = {}  # {other_username: aes_key_bytes}

    def register(self):
        print("\n  [ REGISTRATION ]")
        username = input("  Enter desired username: ").strip()
        if not username:
            print("  ❌ Error: Username cannot be empty.")
            return
        
        print(f"  ⏳ Generating RSA-2048 keypair for {username}...")
        try:
            private_key, public_key = generate_rsa_keypair()
            pub_pem = serialize_public_key(public_key)
            
            print(f"  ⏳ Connecting to server at {SERVER_HOST}:{SERVER_PORT}...")
            resp = send_request("register", {"username": username, "public_key": pub_pem})
            
            if resp["status"] == "ok":
                save_private_key(username, private_key)
                self.username = username
                self.private_key = private_key
                print(f"  ✅ SUCCESS: {resp['message']}")
                print(f"  🔑 Secure keys generated and stored in /keys.")
            else:
                print(f"  ❌ FAILED: {resp['message']}")
        except Exception as e:
            print(f"  ❌ Error during registration: {e}")

    def login(self):
        print("\n  [ LOGIN ]")
        username = input("  Enter your username: ").strip()
        if not username: return
        
        pk = load_private_key(username)
        if not pk:
            print(f"  ❌ Error: No local keys found for '{username}'.")
            print(f"     Please register this username on this machine first.")
            return
        
        self.username = username
        self.private_key = pk
        print(f"  ✅ ACCESS GRANTED: Logged in as '{username}'")

    def list_users(self):
        print("\n  [ NETWORK DIRECTORY ]")
        try:
            resp = send_request("get_users", {})
            if resp["status"] == "ok":
                users = resp["users"]
                if not users:
                    print("  (no other users registered on this network)")
                else:
                    print(f"  {'Username':<20} Last Seen")
                    print(f"  {'-'*20} {'-'*25}")
                    for u in users:
                        marker = " (you)" if u["username"] == self.username else ""
                        time_str = u["last_seen"][:19].replace("T", " ")
                        print(f"  {u['username']:<20} {time_str}{marker}")
            else:
                print(f"  ❌ Error: {resp['message']}")
        except Exception as e:
            print(f"  ❌ Connection Error: {e}")

    def get_public_key(self, target=None):
        if not target:
            target = input("  Recipient username: ").strip()
        if not target: return None
        
        try:
            resp = send_request("get_public_key", {"target": target})
            if resp["status"] == "ok":
                return resp["public_key"]
            else:
                print(f"  ❌ Error: {resp['message']}")
                return None
        except Exception as e:
            print(f"  ❌ Connection Error: {e}")
            return None

    def send_text_message(self):
        print("\n  [ SECURE COMMS ]")
        target = input("  Recipient username: ").strip()
        if not target: return
        
        message = input("  Secure Message: ").strip()
        if not message:
            print("  ❌ Error: Cannot send empty message.")
            return
            
        print(f"  🔒 Encrypting message for {target}...")
        pub_key_pem = self.get_public_key(target)
        if not pub_key_pem:
            return
            
        try:
            payload = encrypt_message(pub_key_pem, message)
            content = json.dumps(payload)
            
            print(f"  🚀 Sending encrypted packet...")
            resp = send_request("send_message", {
                "to": target, "from": self.username,
                "type": "text", "content": content
            })
            
            if resp["status"] == "ok":
                print(f"  ✅ SUCCESS: Message delivered to queue for '{target}'")
                print(f"     Security Mode: {payload.get('security_engine', 'Standard')}")
            else:
                print(f"  ❌ Error: {resp['message']}")
        except Exception as e:
            print(f"  ❌ Encryption/Transport Error: {e}")

    def fetch_messages(self):
        if not self.username or not self.private_key:
            print("  ❌ Not logged in.")
            return
        resp = send_request("get_messages", {"username": self.username})
        if resp["status"] != "ok":
            print(f"  ❌ {resp['message']}")
            return
        messages = resp["messages"]
        if not messages:
            print("  📭 No new messages.")
            return
        print(f"\n  📬 {len(messages)} new message(s):")
        print(f"  {'─'*50}")
        for msg in messages:
            try:
                if msg["type"] == "text":
                    payload = json.loads(msg["content"])
                    plaintext = decrypt_message(self.private_key, payload)
                    print(f"  [{msg['timestamp'][:19]}] {msg['from']}: {plaintext}")
                else:
                    print(f"  [{msg['timestamp'][:19]}] {msg['from']} [Type: {msg['type']}]: {msg['content'][:40]}...")
            except Exception as e:
                print(f"  ⚠️  Could not decrypt message from {msg['from']}: {e}")
        print(f"  {'─'*50}")

# ─── Menu ─────────────────────────────────────────────────────────────────────
def print_banner():
    print("""
  ╔══════════════════════════════════════════════════════╗
  ║     🔐  SECURE MESSAGING CLIENT  🔐                  ║
  ║     End-to-End Encrypted | RSA-2048 + AES-256        ║
  ║     CA Model Making — Network Security               ║
  ╚══════════════════════════════════════════════════════╝
""")

def print_menu(logged_in):
    print("\n  ── MENU ──────────────────────────────────────")
    if not logged_in:
        print("  1) Register new user")
        print("  2) Login (existing user)")
    else:
        print("  3) List all users")
        print("  4) Send encrypted message")
        print("  5) Fetch my messages (decrypt)")
        print("  6) Show my public key")
    print("  0) Exit")
    print("  ─────────────────────────────────────────────")

def main():
    print_banner()
    client = Client()

    while True:
        logged_in = client.username is not None
        print_menu(logged_in)
        if logged_in:
            prompt = f"  [{client.username}] Choice: "
        else:
            prompt = "  Choice: "
        choice = input(prompt).strip()

        print()
        if choice == "0":
            print("  👋 Goodbye!")
            break
        elif choice == "1" and not logged_in:
            client.register()
        elif choice == "2" and not logged_in:
            client.login()
        elif choice == "3" and logged_in:
            client.list_users()
        elif choice == "4" and logged_in:
            client.send_text_message()
        elif choice == "5" and logged_in:
            client.fetch_messages()
        elif choice == "6" and logged_in:
            from cryptography.hazmat.primitives import serialization
            pub = client.private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()
            print(f"  Your public key (shared with server):\n{pub}")
        else:
            print("  ❌ Invalid option.")

if __name__ == "__main__":
    main()
