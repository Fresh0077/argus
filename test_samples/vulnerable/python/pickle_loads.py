import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/state", methods=["POST"])
def restore():
    data = request.data
    state = pickle.loads(data)
    return jsonify({"state": str(state)})
