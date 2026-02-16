import os, time, subprocess, hashlib, sys, threading, re

OT_PORT = 5020
WATCH_DIR = "/app"
TARGET_FILE = "ot_service"
GOLDEN_HASH_FILE = "/etc/ot_service.sha256"
LOCKED = False

def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

def get_file_hash(filepath):
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(4096), b""): sha256.update(block)
        return sha256.hexdigest()
    except: return None

def enforce_nftables(allow=False):
    # ATOMIC UPDATE: Only touch the set, never reload rules
    action = "add" if allow else "delete"
    try:
        cmd = f"nft {action} element inet zta_table trusted_hosts {{ 172.30.2.5 }}"
        subprocess.run(cmd, shell=True, stderr=subprocess.DEVNULL)
        if not allow:
            subprocess.run(f"conntrack -D -p tcp --dport {OT_PORT}", shell=True, stderr=subprocess.DEVNULL)
            log("[-] FIREWALL: Blocked & Active Flows Killed.")
    except: pass

def init_firewall():
    log("[*] INIT: Setting up Scoped NFTables...")
    # HYGIENE FIX: Only flush/create OUR table, leave others alone
    setup = """
    table inet zta_table {
        set trusted_hosts { type ipv4_addr; flags interval; }
        chain input {
            type filter hook input priority 0; policy drop;
            ct state established,related accept
            iif "lo" accept
            ip daddr @trusted_hosts tcp dport 5020 accept
        }
        chain forward { type filter hook forward priority 0; policy accept; }
        chain output { type filter hook output priority 0; policy accept; }
    }
    """
    # Try to delete table first to clean slate (ignore error if not exists)
    subprocess.run("nft delete table inet zta_table", shell=True, stderr=subprocess.DEVNULL)
    subprocess.run(["nft", "-f", "-"], input=setup.encode(), check=True)

def directory_monitor():
    global LOCKED
    log(f"[*] EVENT MONITOR: Watching {WATCH_DIR}...")
    cmd = ["inotifywait", "-m", "-e", "moved_to", "-e", "close_write", "-e", "delete", WATCH_DIR]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for line in proc.stdout:
        if TARGET_FILE in line:
            log(f"[-] CRITICAL ALERT: Directory Event Detected: {line.strip()}")
            LOCKED = True
            enforce_nftables(allow=False)
            sys.exit(1)

def verify_integrity(golden_hash):
    global LOCKED
    try:
        cmd = f"ss -lptn 'sport = :{OT_PORT}'"
        out = subprocess.check_output(cmd, shell=True).decode()
        if "pid=" in out:
            pid = re.search(r'pid=(\d+)', out).group(1)
            target_path = os.readlink(f"/proc/{pid}/exe")

            # CHECK 1: Fileless / Memfd
            is_memfd = False
            if "memfd" in target_path or "(deleted)" in target_path: is_memfd = True
            try:
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    if "memfd" in link or "deleted" in link: is_memfd = True
            except: pass

            if is_memfd:
                 log(f"[-] INTEGRITY VIOLATION: Fileless/Memfd execution detected (PID {pid})")
                 enforce_nftables(allow=False)
                 LOCKED = True
                 return

            # CHECK 2: Hash Verification
            curr_hash = get_file_hash(target_path)
            if curr_hash == golden_hash:
                if not LOCKED: enforce_nftables(allow=True)
            else:
                log("[-] INTEGRITY VIOLATION: Hash mismatch.")
                enforce_nftables(allow=False)
                LOCKED = True
    except: pass

def main():
    global LOCKED
    init_firewall()
    try:
        with open(GOLDEN_HASH_FILE, "r") as f: GOLDEN_HASH = f.read().strip()
    except: return

    t = threading.Thread(target=directory_monitor)
    t.daemon = True
    t.start()

    log("[*] AGENT RUNNING...")
    while not LOCKED:
        verify_integrity(GOLDEN_HASH)
        time.sleep(1)

if __name__ == "__main__":
    main()
