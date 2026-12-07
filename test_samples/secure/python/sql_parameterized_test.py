import sqlite3

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect(":memory:")


@app.route("/users")
def find_user():
    user_id = request.args.get("id", "")
    cursor = db.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return str(cursor.fetchall())
