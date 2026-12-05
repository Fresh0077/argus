import json
from flask import Flask, jsonify, request

app = Flask(__name__)

@app.route("/config", methods=["POST"])
def load_config():
    raw = request.data
    config = json.loads(raw)
    return jsonify(config)
