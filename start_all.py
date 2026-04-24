import subprocess
import time
import os
import sys
import shutil

def run_command(command_str, name, cwd, in_new_window=True):
    print(f"[*] Starting {name}...")
    if in_new_window and sys.platform == "win32":
        # Using 'start' to open in a new command prompt window
        # /D specifies the starting directory
        full_cmd = f'start "{name}" /D "{cwd}" cmd /k {command_str}'
        return subprocess.Popen(full_cmd, shell=True)
    else:
        return subprocess.Popen(command_str, shell=True, cwd=cwd)

def check_dependencies():
    print("[*] Checking Python dependencies...")
    try:
        import cryptography
        import fastapi
        import uvicorn
        import requests
        print("    [OK] Python dependencies verified.")
        return True
    except ImportError as e:
        print(f"    [FAIL] Missing dependency: {e.name}")
        print(f"    [!] Please run: pip install -r requirements.txt")
        return False

def main():
    root_dir = os.path.dirname(os.path.abspath(__file__))
    server_dir = os.path.join(root_dir, "server")
    dashboard_dir = os.path.join(root_dir, "dashboard")
    
    python_exe = sys.executable

    print("\n" + "="*60)
    print("      SECURE MESSAGING SYSTEM - PRE-FLIGHT CHECK")
    print("="*60)

    if not check_dependencies():
        choice = input("\n[?] Attempt to install missing dependencies? (y/n): ").lower()
        if choice == 'y':
            subprocess.run([python_exe, "-m", "pip", "install", "-r", "requirements.txt"])
        else:
            print("[!] Startup aborted.")
            return

    print("\n[*] Initializing services...")
    
    # 1. Start Socket Server
    server_proc = run_command(f'"{python_exe}" server.py', "Socket-Server-9999", server_dir)
    
    # 2. Start API Server
    api_proc = run_command(f'"{python_exe}" api_server.py', "API-Server-8000", server_dir)

    # 3. Start Dashboard (Optional)
    dash_proc = None
    if os.path.exists(os.path.join(dashboard_dir, "node_modules")):
        start_dash = input("\n[?] Start React Dashboard automatically? (y/n): ").lower()
        if start_dash == 'y':
            dash_proc = run_command('npm run dev', "Vite-Dashboard", dashboard_dir)
    else:
        print("\n[i] Dashboard node_modules not found. Skipping automatic dashboard start.")

    print("\n" + "="*60)
    print(" [OK] ALL SYSTEMS GO")
    print("="*60)
    print(f" • Socket Server: Running on port 9999")
    print(f" • API Server:    Running on port 8000")
    print(f" • Dashboard:     http://localhost:5173")
    print("-" * 60)
    print(" [TIP] To use the client, run: python client/client.py")
    print(" [TIP] Press Ctrl+C in this window to terminate all services")
    print("="*60 + "\n")

    try:
        while True:
            time.sleep(2)
            # Basic health check (poll processes)
            if server_proc.poll() is not None:
                print("[-] Socket Server stopped.")
            if api_proc.poll() is not None:
                print("[-] API Server stopped.")
            if dash_proc and dash_proc.poll() is not None:
                print("[-] Dashboard stopped.")
    except KeyboardInterrupt:
        print("\n[STOP] Shutting down services...")
        # Processes in separate windows won't be killed by terminate() easily on Windows
        # but we can try. 
        server_proc.terminate()
        api_proc.terminate()
        if dash_proc:
            dash_proc.terminate()
        print("[OK] Services signaled to stop. Close the terminal windows manually if they remain open.")
        time.sleep(1)

if __name__ == "__main__":
    main()
