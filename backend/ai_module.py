def analyze_threat(log, threat):
    attack = log["attack"]

    if attack == "ddos":
        return "High", "Distributed Denial of Service attack detected. Immediate action required."

    elif attack == "sql_injection":
        return "High", "SQL Injection attempt detected. Database may be at risk."

    elif attack == "xss":
        return "Medium", "Cross-Site Scripting attempt detected."

    elif attack == "bruteforce":
        return "Medium", "Multiple login attempts detected. Possible brute force attack."

    else:
        return "Low", "Normal activity."