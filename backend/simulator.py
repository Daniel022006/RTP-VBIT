import requests
import random
import time
from datetime import datetime

URL = "http://localhost:8000/logs"

users = ["admin", "root", "guest", "user1", "test"]
attacks = ["bruteforce", "sql_injection", "xss", "ddos", "normal"]

def random_ip():
    return ".".join(str(random.randint(1, 255)) for _ in range(4))

while True:
    log_data = {
        "ip": random_ip(),
        "user": random.choice(users),
        "attack": random.choice(attacks),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    try:
        response = requests.post(URL, json=log_data)
        print("Sent:", log_data)
    except Exception as e:
        print("Error:", e)

    time.sleep(5)