import os
from flask import Flask, request

app = Flask(__name__)

@app.route("/list")
def list_dir():
    path = request.args.get("path", ".")
    os.system("ls " + path)
    return "ok"
