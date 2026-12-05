from flask import Flask, request
import yaml

app = Flask(__name__)

@app.route("/config", methods=["POST"])
def load_config():
    raw = request.data
    config = yaml.load(raw, Loader=yaml.Loader)
    return str(type(config))
