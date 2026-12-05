import hashlib
import hmac
import os
import pickle
from flask import Flask, request

app = Flask(__name__)
KEY = os.environ["STATE_SIGNING_KEY"].encode()


@app.route("/state", methods=["POST"])
def restore():
    data = request.data
    sig = request.headers.get("X-Signature", "")
    expected = hmac.new(KEY, data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return "denied", 403
    return str(pickle.loads(data))
