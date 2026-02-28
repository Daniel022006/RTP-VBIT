blocked_ips = set()

def take_action(log, severity):
    if severity == "High":
        blocked_ips.add(log["ip"])
        print(f"[ACTION] Blocking IP {log['ip']}")
    else:
        print(f"[ACTION] Logged incident from {log['ip']}")

def get_blocked_ips():
    return list(blocked_ips)