import ipaddress
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "invalid host", 400
    subprocess.run(["ping", "-c", "1", host], check=False)
    return "ok"
