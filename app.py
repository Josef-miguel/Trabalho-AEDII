"""
LABORATORIO VULNERAVEL - APENAS PARA ESTUDO E TESTES AUTORIZADOS
Contem SQL Injection de proposito. Rode somente em localhost / rede isolada.
Nunca exponha este app na internet.

Uso:
    pip install flask
    python app.py
Acesse: http://127.0.0.1:5000
"""
import os
import sqlite3
from flask import Flask, request, session, redirect, render_template_string

app = Flask(__name__)
app.secret_key = "lab-inseguro"
DB = "lab.db"


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    c = con.cursor()
    c.execute("""CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT,
        password TEXT,
        email TEXT,
        role TEXT)""")
    c.executemany(
        "INSERT INTO users (username, password, email, role) VALUES (?,?,?,?)",
        [
            ("admin", "S3nh4Sup3rS3cr3t4!", "admin@lab.local", "admin"),
            ("maria", "maria123", "maria@lab.local", "user"),
            ("joao", "joao2024", "joao@lab.local", "user"),
            ("ana", "qwerty", "ana@lab.local", "user"),
        ],
    )
    c.execute("CREATE TABLE flags (id INTEGER PRIMARY KEY, flag TEXT)")
    c.execute("INSERT INTO flags (flag) VALUES ('FLAG{sql_injection_dump_ok}')")
    con.commit()
    con.close()


def query(sql):
    con = sqlite3.connect(DB)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


BASE = """
<!doctype html>
<html lang="pt-br"><head><meta charset="utf-8"><title>Lab SQLi</title>
<style>
 body{font-family:sans-serif;max-width:720px;margin:40px auto;padding:0 16px}
 .aviso{background:#fff3cd;border:1px solid #e0c36a;padding:8px 12px;border-radius:6px;font-size:14px}
 table{border-collapse:collapse;width:100%;margin-top:12px}
 td,th{border:1px solid #bbb;padding:6px 10px;text-align:left}
 .erro{color:#b00020;font-family:monospace;white-space:pre-wrap}
 input{padding:6px;margin:4px 0}
</style></head><body>
<div class="aviso">&#9888; Aplicação intencionalmente vulnerável. Use apenas em ambiente local/isolado.</div>
<!-- Usuário de teste: ana -->
{{ body|safe }}
</body></html>
"""


def page(body, **ctx):
    return render_template_string(BASE, body=render_template_string(body, **ctx))


@app.route("/")
def index():
    return redirect("/home" if "user" in session else "/login")


# VULNERAVEL: login via GET, concatenacao direta na query
@app.route("/login")
def login():
    u = request.args.get("username")
    p = request.args.get("password")
    msg = ""
    if u is not None and p is not None:
        sql = f"SELECT id, username, role FROM users WHERE username='{u}' AND password='{p}'"
        try:
            rows = query(sql)
            if rows:
                session["user"] = rows[0][1]
                session["role"] = rows[0][2]
                return redirect("/home")
            msg = "Usuário ou senha inválidos."
        except Exception as e:
            msg = f"Erro SQL: {e}\n\nQuery: {sql}"
    return page("""
        <h2>Login</h2>
        <form method="get" action="/login">
          <input name="username" placeholder="usuário"><br>
          <input name="password" type="password" placeholder="senha"><br>
          <button>Entrar</button>
        </form>
        <p class="erro">{{ msg }}</p>
    """, msg=msg)


@app.route("/home")
def home():
    if "user" not in session:
        return redirect("/login")
    return page("""
        <h2>Página principal</h2>
        <p>Bem-vindo, <b>{{ u }}</b> (perfil: {{ r }}).</p>
        <h3>Consultar usuário por ID</h3>
        <form method="get" action="/user">
          <input name="id" value="1"><button>Buscar</button>
        </form>
        <p>Ou direto pela URL: <code>/user?id=1</code></p>
        <p><a href="/logout">Sair</a></p>
    """, u=session["user"], r=session["role"])


# VULNERAVEL: parametro numerico concatenado (suporta UNION, error-based)
@app.route("/user")
def user():
    if "user" not in session:
        return redirect("/login")
    uid = request.args.get("id", "1")
    sql = f"SELECT id, username, email, role FROM users WHERE id={uid}"
    erro, rows = "", []
    try:
        rows = query(sql)
    except Exception as e:
        erro = f"Erro SQL: {e}\n\nQuery: {sql}"
    return page("""
        <h2>Detalhes do usuário</h2>
        <table>
          <tr><th>ID</th><th>Usuário</th><th>E-mail</th><th>Perfil</th></tr>
          {% for r in rows %}<tr>{% for c in r %}<td>{{ c }}</td>{% endfor %}</tr>{% endfor %}
        </table>
        <p class="erro">{{ erro }}</p>
        <p><a href="/home">Voltar</a></p>
    """, rows=rows, erro=erro)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
