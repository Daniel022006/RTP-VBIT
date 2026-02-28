from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from collections import Counter
import csv
from io import StringIO

from detection import detect_threat
from ai_module import analyze_threat
from response import take_action, get_blocked_ips

app = FastAPI()

app.mount("/static", StaticFiles(directory="dashboard/static"), name="static")
templates = Jinja2Templates(directory="dashboard/templates")

class LogEntry(BaseModel):
    ip: str
    user: str
    attack: str
    timestamp: str

logs_db = []

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"

# -------------------- HELPERS --------------------

def threat_score(attack):
    scores = {
        "sql_injection": 90,
        "bruteforce": 70,
        "xss": 65,
        "normal": 10
    }
    return scores.get(attack, 20)

def risk_level(score):
    if score >= 80:
        return "Critical"
    elif score >= 60:
        return "Dangerous"
    elif score >= 30:
        return "Suspicious"
    else:
        return "Safe"

def detect_country(ip):
    if ip.startswith("107"):
        return "USA"
    if ip.startswith("134"):
        return "Germany"
    if ip.startswith("186"):
        return "Brazil"
    return "Unknown"

# -------------------- LOG ROUTES --------------------

@app.post("/logs")
def receive_log(entry: LogEntry):
    log = entry.dict()

    threat = detect_threat(log)
    severity, explanation = analyze_threat(log, threat)

    score = threat_score(log["attack"])

    log["severity"] = severity
    log["explanation"] = explanation
    log["score"] = score
    log["risk"] = risk_level(score)
    log["country"] = detect_country(log["ip"])

    logs_db.append(log)
    take_action(log, severity)

    return {"status": "processed"}

@app.get("/logs")
def get_logs():
    return logs_db

@app.get("/blocked")
def blocked():
    return get_blocked_ips()

@app.post("/manual-block")
def manual_block(data: dict):
    ip = data.get("ip")
    take_action({"ip": ip}, "High")
    return {"status": "blocked"}

@app.post("/clear")
def clear_logs():
    logs_db.clear()
    return {"status": "cleared"}

@app.get("/export")
def export_logs():
    return JSONResponse(logs_db)

# -------------------- AI INTELLIGENCE --------------------

@app.get("/intelligence")
def intelligence():
    if not logs_db:
        return {}

    users = [l["user"] for l in logs_db]
    attacks = [l["attack"] for l in logs_db]

    return {
        "most_user": Counter(users).most_common(1)[0][0],
        "most_attack": Counter(attacks).most_common(1)[0][0],
        "trend": "Increasing" if len(logs_db) > 5 else "Stable",
        "confidence": "94%",
        "recommendation": "Enable permanent block"
    }

@app.get("/country-data")
def country_data():
    countries = [l["country"] for l in logs_db]
    return dict(Counter(countries))

# -------------------- LOGIN --------------------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        response = RedirectResponse("/", status_code=302)
        response.set_cookie(key="auth", value="true", httponly=True)
        return response
    return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials"})

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    if request.cookies.get("auth") != "true":
        return RedirectResponse("/login")
    return templates.TemplateResponse("dashboard.html", {"request": request})

@app.get("/logout")
def logout():
    response = RedirectResponse("/login")
    response.delete_cookie("auth")
    return response


@app.get("/summary")
def get_summary():
    total = len(logs_db)

    high = sum(1 for log in logs_db if log["severity"] == "High")
    medium = sum(1 for log in logs_db if log["severity"] == "Medium")
    low = sum(1 for log in logs_db if log["severity"] == "Low")

    ip_count = {}
    for log in logs_db:
        ip = log["ip"]
        ip_count[ip] = ip_count.get(ip, 0) + 1

    top_ip = max(ip_count, key=ip_count.get) if ip_count else "None"

    return {
        "total_attacks": total,
        "high": high,
        "medium": medium,
        "low": low,
        "top_attacker": top_ip
    }


@app.get("/chart-data")
def chart_data():
    attack_types = {}

    for log in logs_db:
        attack = log["attack"]
        attack_types[attack] = attack_types.get(attack, 0) + 1

    return attack_types




# -------------------- SEVERITY DATA --------------------

@app.get("/severity-data")
def severity_data():
    severity_count = {}

    for log in logs_db:
        sev = log["severity"]
        severity_count[sev] = severity_count.get(sev, 0) + 1

    return severity_count


# -------------------- TIMELINE DATA --------------------

@app.get("/timeline-data")
def timeline_data():
    timeline = {}

    for log in logs_db:
        time = log["timestamp"]
        timeline[time] = timeline.get(time, 0) + 1

    return timeline