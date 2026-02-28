def detect_threat(log):
    if "Failed login" in log["attack"]:
        return "Brute Force"
    elif "Privilege" in log["attack"]:
        return "Privilege Escalation"
    elif "Multiple requests" in log["attack"]:
        return "Possible DDoS"
    else:
        return "Unknown"