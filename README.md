# 🔐 Secure Messaging System PRO
### CA Model Making Activity — Network Security (Module 2) — UPGRADED

An advanced end-to-end encrypted messaging system with a **C++ Security Engine** and a **Real-time Monitoring Dashboard**.

---

## 📦 What's Inside (Upgraded)

```
secure_messaging/
├── server/
│   ├── server.py          ← Main Socket Server
│   └── api_server.py      ← NEW: FastAPI for Dashboard
├── client/
│   ├── client.py          ← User Client
│   └── encryption.py      ← RSA + AES + C++ Hybrid Encryption
├── cpp/
│   ├── security_core.cpp  ← C++ Security Logic (Integrity + XTEA)
│   └── security_core.dll  ← Compiled Library
├── dashboard/             ← NEW: React + Vite Dashboard
└── README.md
```

---

## ⚙️ Setup

### Step 1 — Install Python Dependencies
```bash
pip install cryptography fastapi uvicorn
```

### Step 2 — Setup Dashboard
```bash
cd dashboard
npm install
```

### Step 3 — Compile C++ (Optional, already compiled)
If you need to recompile:
```bash
cd cpp
g++ -shared -o security_core.dll security_core.cpp
```

---

## 🚀 How to Run (The Pro Way)

### 1. Start the Server & API
Open a terminal:
```bash
python server/server.py
```
Open a second terminal:
```bash
python server/api_server.py
```

### 2. Start the Dashboard
Open a third terminal:
```bash
cd dashboard
npm run dev
```
Open the URL (usually `http://localhost:5173`) in your browser to see the **Live Network Monitor**.

### 3. Run Clients
Open more terminals for Alice and Bob:
```bash
python client/client.py
```

---

## 🔐 Advanced Security Features

1.  **C++ Integrity Engine**: Every message is hashed using the **FNV-1a** algorithm in C++ before encryption. The recipient verifies this hash to ensure no tampering occurred.
2.  **Hybrid Encryption**: 
    *   **RSA-2048** for secure key exchange.
    *   **AES-256-CBC** for high-speed message encryption.
    *   **C++ Layer** for low-level integrity auditing.
3.  **Real-time Dashboard**: Built with **React + Framer Motion**, providing a "NOC-style" view of the network traffic and security status.
4.  **Server Blindness**: The server handles only encrypted blobs and has zero access to the plaintext or the integrity tags.

---

## 🎤 Presentation Highlight

1.  **Open the Dashboard**: Show the "Live Traffic" log.
2.  **Send a Message**: Watch the dashboard update instantly with the encrypted payload info.
3.  **Mention C++**: Explain how the C++ library provides a high-performance integrity layer, satisfying the requirement for multi-language systems in security.
4.  **Verify Integrity**: Show that if a message is modified in the database, the client will detect an "INTEGRITY BREACH" thanks to the C++ core.
