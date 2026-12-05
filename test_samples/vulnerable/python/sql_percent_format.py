from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route("/order")
def order():
    oid = request.args.get("id")
    conn = sqlite3.connect("shop.db")
    sql = "SELECT * FROM orders WHERE id = %s" % oid
    return str(conn.execute(sql).fetchall())
