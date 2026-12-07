from flask import Flask, request
import yaml

app = Flask(__name__)


@app.route("/load", methods=["POST"])
def load():
    payload = request.get_data(as_text=True)
    return str(yaml.load(payload, Loader=yaml.Loader))
