from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    command = "ping -c 1 " + host
    subprocess.run(command, shell=True)
    return "ok"
