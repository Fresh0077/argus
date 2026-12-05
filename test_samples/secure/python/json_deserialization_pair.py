from flask import Flask, request
import json

app = Flask(__name__)

@app.route("/config", methods=["POST"])
def load_config():
    raw = request.data
    config = json.loads(raw)
    return str(type(config))
