from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/api/items")
def items():
    page = request.args.get("page", "1")
    return jsonify({"page": page, "items": []})
