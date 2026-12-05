from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route("/user")
def show_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = ?"
    rows = conn.execute(query, (uid,)).fetchall()
    return str(rows)
