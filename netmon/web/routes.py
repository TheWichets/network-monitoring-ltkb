
from flask import Flask, render_template, jsonify

app = Flask(__name__)

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/devices")
def get_devices():
    devices = [
        {
            "hostname": "Gateway Router",
            "ip": "192.168.1.1",
            "mac": "AA:BB:CC:11:22:33",
            "type": "Router",
            "status": "online"
        },
        {
            "hostname": "Main Server",
            "ip": "192.168.1.10",
            "mac": "AA:BB:CC:44:55:66",
            "type": "Server",
            "status": "online"
        }
    ]

    return jsonify(devices)
