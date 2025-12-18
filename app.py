from flask import Flask, render_template, request, redirect, session, jsonify
from flask_session import Session
from flask_socketio import SocketIO
from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from email.mime.text import MIMEText
import smtplib
import datetime
import psutil
import netifaces
import subprocess

# ------------------------------------
# FLASK + SOCKET.IO (WINDOWS SAFE)
# ------------------------------------
app = Flask(__name__)
app.secret_key = "SUPER_KEY"
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ------------------------------------
# MONGODB
# ------------------------------------
client = MongoClient("mongodb://localhost:27017/")
db = client["threat_system_manual"]
users = db["users"]
threats = db["threats"]
email_logs = db["email_logs"]

# ------------------------------------
# PREDEFINED ADMIN
# ------------------------------------
ADMIN_EMAIL = "admin@threat.com"
ADMIN_PASS = "Admin@123"

# ------------------------------------
# EMAIL SETTINGS
# ------------------------------------
SMTP_EMAIL = "aryahanumanthu@gmail.com"
SMTP_PASSWORD = "nfpj pses oirr kqsv"

def send_email_alert(email, ttype, msg):
    body = f"""
⚠ MANUAL THREAT ALERT ⚠

User: {email}
Type: {ttype}
Message: {msg}
Time: {datetime.datetime.now()}
"""

    mail = MIMEText(body)
    mail["Subject"] = "⚠ Manual Threat Alert"
    mail["From"] = SMTP_EMAIL
    mail["To"] = email

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.send_message(mail)

    email_logs.insert_one({
        "email": email,
        "type": ttype,
        "message": msg,
        "timestamp": datetime.datetime.now()
    })


# ---------------------------------------------------------
# REAL HUMAN-READABLE NETWORK INFO (WiFi SSID + Speed)
# ---------------------------------------------------------
@app.route("/network-info")
def network_info():

    info = {
        "network": "Unknown",
        "ssid": "Unknown",
        "ip": "Unknown",
        "mac": "Unknown",
        "speed": "Unknown",
        "signal": "Unknown",
        "status": "Disconnected"
    }

    try:
        # --------------------------------
        # 1️⃣ Extract WiFi info using netsh
        # --------------------------------
        try:
            result = subprocess.check_output(
                "netsh wlan show interfaces", 
                shell=True, 
                stderr=subprocess.DEVNULL
            )
            output = result.decode("utf-8", errors="ignore").splitlines()

            for line in output:
                line = line.strip()

                if line.startswith("SSID") and "BSSID" not in line:
                    info["ssid"] = line.split(":", 1)[1].strip()

                if line.startswith("State"):
                    state = line.split(":", 1)[1].strip().lower()
                    info["status"] = "Connected" if "connected" in state else "Disconnected"

                if line.startswith("Receive rate"):
                    info["speed"] = line.split(":", 1)[1].strip() + " Mbps"

                if line.startswith("Signal"):
                    info["signal"] = line.split(":", 1)[1].strip()

            # If SSID exists → it's WiFi
            if info["ssid"] != "Unknown":
                info["network"] = "WiFi"

        except:
            pass

        # --------------------------------
        # 2️⃣ Get IP + MAC (WiFi or Ethernet)
        # --------------------------------
        for iface in netifaces.interfaces():

            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET not in addrs:
                continue

            info["ip"] = addrs[netifaces.AF_INET][0].get("addr", "Unknown")
            info["mac"] = addrs.get(netifaces.AF_LINK, [{}])[0].get("addr", "Unknown").upper()

            break

        # --------------------------------
        # 3️⃣ Ethernet fallback mode
        # --------------------------------
        if info["ssid"] == "Unknown":
            info["network"] = "Ethernet"

            for iface, stats in psutil.net_if_stats().items():
                if stats.isup and stats.speed > 0:
                    info["speed"] = f"{stats.speed} Mbps"
                    info["status"] = "Connected"
                    break

    except Exception as e:
        print("Network Error:", e)

    return jsonify(info)


# ------------------------------------
# THREAT GENERATOR (ADMIN ONLY)
# ------------------------------------
@app.route("/threat-generator", methods=["GET","POST"])
def threat_generator():

    if "email" not in session or session["role"] != "admin":
        return "ACCESS DENIED — ADMIN ONLY"

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        ttype = request.form["type"]
        msg = request.form["message"]

        threats.insert_one({
            "user_email": email,
            "type": ttype,
            "message": msg,
            "timestamp": datetime.datetime.now()
        })

        # Realtime push
        socketio.emit("new_threat", {
            "email": email,
            "type": ttype,
            "message": msg,
            "timestamp": str(datetime.datetime.now())
        })

        # Email alert
        send_email_alert(email, ttype, msg)

        return "Threat Sent Successfully!"

    user_list = list(users.find({"role": "user"}))
    return render_template("threat_generator.html", users=user_list)


# ------------------------------------
# LOGIN SYSTEM
# ------------------------------------
@app.route("/login", methods=["GET","POST"])
def login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        # ADMIN LOGIN
        if email == ADMIN_EMAIL and password == ADMIN_PASS:
            session.update({
                "email": email,
                "role": "admin",
                "name": "ADMIN",
                "device": "ADMIN PANEL"
            })
            return redirect("/threat-generator")

        # USER LOGIN
        user = users.find_one({"email": email})

        if not user:
            return "Invalid Email"
        if not check_password_hash(user["password"], password):
            return "Invalid Password"

        session.update({
            "email": user["email"],
            "role": "user",
            "name": user["name"],
            "device": user["device"]
        })

        return redirect("/dashboard")

    return render_template("login.html")


# ------------------------------------
# USER REGISTER
# ------------------------------------
@app.route("/register", methods=["GET","POST"])
def register():

    if request.method == "POST":

        email = request.form["email"].strip().lower()

        if users.find_one({"email": email}):
            return "Email already registered!"

        users.insert_one({
            "email": email,
            "name": request.form["name"],
            "device": request.form["device"],
            "role": "user",
            "password": generate_password_hash(request.form["password"])
        })

        return redirect("/login")

    return render_template("register.html")


# ------------------------------------
# USER DASHBOARD
# ------------------------------------
@app.route("/dashboard")
def dashboard():

    if "email" not in session or session["role"] != "user":
        return redirect("/login")

    return render_template(
        "dashboard.html",
        email=session["email"],
        name=session["name"],
        device=session["device"]
    )


# ------------------------------------
# LANDING PAGE
# ------------------------------------
@app.route("/landing")
def landing():
    return render_template("landing.html")


# ------------------------------------
# HOME REDIRECT → LANDING
# ------------------------------------
@app.route("/")
def home():
    return redirect("/landing")


# ------------------------------------
# RUN SERVER
# ------------------------------------
if __name__ == "__main__":
    socketio.run(app, debug=True)
