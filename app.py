from flask import Flask,request,jsonify
from werkzeug.security import generate_password_hash,check_password_hash
import sqlite3
app=Flask(__name__)
def db():
    c=sqlite3.connect("users.db"); c.row_factory=sqlite3.Row; return c
with db() as c: c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT)")
@app.post("/api/register")
def register():
    d=request.get_json(silent=True) or {}; u=str(d.get("username","")).strip(); p=str(d.get("password",""))
    if len(u)<3 or len(p)<8: return jsonify(error="Username 3+ chars; password 8+ chars."),400
    try:
        with db() as c: c.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",(u,generate_password_hash(p)))
        return jsonify(message="Registered"),201
    except sqlite3.IntegrityError: return jsonify(error="Username already exists"),409
@app.post("/api/login")
def login():
    d=request.get_json(silent=True) or {}
    with db() as c: user=c.execute("SELECT * FROM users WHERE username=?",(str(d.get("username","")),)).fetchone()
    if not user or not check_password_hash(user["password_hash"],str(d.get("password",""))): return jsonify(error="Invalid login"),401
    return jsonify(message="Login successful",user_id=user["id"])
@app.get("/api/health")
def health(): return jsonify(status="ok")
if __name__=="__main__": app.run(debug=True)
