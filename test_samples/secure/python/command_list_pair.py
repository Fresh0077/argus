from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    subprocess.run(["ping", "-c", "1", host], shell=False)
    return "ok"
