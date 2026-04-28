import os
import re
import time
import sqlite3
import hashlib
from datetime import datetime
from functools import wraps
from collections import defaultdict

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, jsonify, g
)
from werkzeug.utils import secure_filename
from PIL import Image

# configurações dos dados enviados para upload
BASE_DIR   = os.path.dirname(__file__)
DB_PATH    = os.path.join(BASE_DIR, "ecoalerta.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
MAX_BYTES  = 5 * 1024 * 1024          
ALLOWED    = {"png", "jpg", "jpeg", "gif", "webp"}
SPAM_LIMIT = 5                         

CATEGORIES = [
    "Lixo acumulado",
    "Buraco na rua",
    "Iluminação pública",
    "Esgoto/vazamento",
    "Outros",
]

STATUS_LABELS = {
    "pendente":   ("🟡", "Pendente"),
    "em_analise": ("🔵", "Em análise"),
    "resolvido":  ("🟢", "Resolvido"),
}

app = Flask(__name__)
app.secret_key = os.urandom(32)

# ─── Rate-limit store (in-memory) ─────────────────────────────────────────────
_rate: dict[str, list[float]] = defaultdict(list)


def rate_ok(ip: str) -> bool:
    now   = time.time()
    times = [t for t in _rate[ip] if now - t < 60]
    _rate[ip] = times
    if len(times) >= SPAM_LIMIT:
        return False
    _rate[ip].append(now)
    return True


# ─── DB helpers ───────────────────────────────────────────────────────────────
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS problems (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            descricao   TEXT    NOT NULL,
            categoria   TEXT    NOT NULL,
            localizacao TEXT    NOT NULL,
            latitude    REAL,
            longitude   REAL,
            imagem      TEXT,
            status      TEXT    NOT NULL DEFAULT 'pendente',
            ip          TEXT,
            criado_em   TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS admins (
            id    INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            senha TEXT        NOT NULL
        );
        """)
        # seed admin (login=admin / senha=admin123)
        pw = hashlib.sha256(b"admin123").hexdigest()
        db.execute(
            "INSERT OR IGNORE INTO admins (login, senha) VALUES (?, ?)",
            ("admin", pw),
        )
        db.commit()


# ─── Auth helpers ─────────────────────────────────────────────────────────────
def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*a, **kw)
    return wrapper


def sanitize(text: str) -> str:
    """Strip HTML tags and normalise whitespace."""
    text = re.sub(r"<[^>]+>", "", text)
    return text.strip()


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED


# ─── Routes: citizen ──────────────────────────────────────────────────────────
@app.route("/")
def index():
    db    = get_db()
    cat   = request.args.get("categoria", "")
    st    = request.args.get("status", "")
    query = "SELECT * FROM problems WHERE 1=1"
    args  = []
    if cat:
        query += " AND categoria = ?"
        args.append(cat)
    if st:
        query += " AND status = ?"
        args.append(st)
    query += " ORDER BY id DESC"
    rows = db.execute(query, args).fetchall()
    return render_template(
        "index.html",
        problems=rows,
        categories=CATEGORIES,
        status_labels=STATUS_LABELS,
        sel_cat=cat,
        sel_st=st,
    )


@app.route("/registrar", methods=["GET", "POST"])
def registrar():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"

        # spam guard
        if not rate_ok(ip):
            flash("Muitas tentativas. Aguarde um minuto.", "error")
            return redirect(url_for("registrar"))

        descricao   = sanitize(request.form.get("descricao", ""))
        categoria   = request.form.get("categoria", "")
        localizacao = sanitize(request.form.get("localizacao", ""))
        latitude    = request.form.get("latitude") or None
        longitude   = request.form.get("longitude") or None

        # validation
        erros = []
        if len(descricao) < 5:
            erros.append("Descrição deve ter pelo menos 5 caracteres.")
        if categoria not in CATEGORIES:
            erros.append("Selecione uma categoria válida.")
        if not localizacao:
            erros.append("Localização é obrigatória.")

        imagem_nome = None
        file = request.files.get("imagem")
        if file and file.filename:
            if not allowed_file(file.filename):
                erros.append("Formato de imagem inválido (PNG, JPG, GIF, WEBP).")
            else:
                data = file.read()
                if len(data) > MAX_BYTES:
                    erros.append("Imagem muito grande (máx 5 MB).")
                else:
                    file.seek(0)
                    fname = secure_filename(
                        f"{int(time.time())}_{file.filename}"
                    )
                    save_path = os.path.join(UPLOAD_DIR, fname)
                    file.save(save_path)
                    # verify it's a real image
                    try:
                        Image.open(save_path).verify()
                        imagem_nome = fname
                    except Exception:
                        os.remove(save_path)
                        erros.append("Arquivo inválido. Envie uma imagem real.")

        if erros:
            for e in erros:
                flash(e, "error")
            return render_template("registrar.html", categories=CATEGORIES,
                                   form=request.form)

        db = get_db()
        db.execute(
            """INSERT INTO problems
               (descricao, categoria, localizacao, latitude, longitude,
                imagem, status, ip, criado_em)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                descricao, categoria, localizacao,
                latitude, longitude, imagem_nome,
                "pendente", ip,
                datetime.now().strftime("%d/%m/%Y %H:%M"),
            ),
        )
        db.commit()
        flash("Problema registrado com sucesso! ✅", "success")
        return redirect(url_for("index"))

    return render_template("registrar.html", categories=CATEGORIES, form={})


@app.route("/problema/<int:pid>")
def detalhe(pid):
    row = get_db().execute(
        "SELECT * FROM problems WHERE id=?", (pid,)
    ).fetchone()
    if not row:
        flash("Problema não encontrado.", "error")
        return redirect(url_for("index"))
    return render_template(
        "detalhe.html", p=row, status_labels=STATUS_LABELS
    )


# ─── Routes: admin ────────────────────────────────────────────────────────────
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        login = request.form.get("login", "")
        senha = hashlib.sha256(
            request.form.get("senha", "").encode()
        ).hexdigest()
        row = get_db().execute(
            "SELECT id FROM admins WHERE login=? AND senha=?", (login, senha)
        ).fetchone()
        if row:
            session["admin"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Credenciais inválidas.", "error")
    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    db   = get_db()
    rows = db.execute(
        "SELECT * FROM problems ORDER BY id DESC"
    ).fetchall()
    total    = len(rows)
    pendente = sum(1 for r in rows if r["status"] == "pendente")
    analise  = sum(1 for r in rows if r["status"] == "em_analise")
    resolvido= sum(1 for r in rows if r["status"] == "resolvido")
    return render_template(
        "admin.html",
        problems=rows,
        status_labels=STATUS_LABELS,
        categories=CATEGORIES,
        total=total,
        pendente=pendente,
        analise=analise,
        resolvido=resolvido,
    )


@app.route("/admin/status/<int:pid>", methods=["POST"])
@admin_required
def admin_status(pid):
    novo = request.form.get("status", "")
    if novo not in STATUS_LABELS:
        flash("Status inválido.", "error")
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    db.execute("UPDATE problems SET status=? WHERE id=?", (novo, pid))
    db.commit()
    flash("Status atualizado.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/delete/<int:pid>", methods=["POST"])
@admin_required
def admin_delete(pid):
    db = get_db()
    row = db.execute(
        "SELECT imagem FROM problems WHERE id=?", (pid,)
    ).fetchone()
    if row and row["imagem"]:
        path = os.path.join(UPLOAD_DIR, row["imagem"])
        if os.path.exists(path):
            os.remove(path)
    db.execute("DELETE FROM problems WHERE id=?", (pid,))
    db.commit()
    flash("Registro removido.", "success")
    return redirect(url_for("admin_dashboard"))


# ─── API (JSON) ───────────────────────────────────────────────────────────────
@app.route("/api/problems")
def api_problems():
    rows = get_db().execute(
        "SELECT id, descricao, categoria, localizacao, latitude, longitude,"
        " status, criado_em FROM problems ORDER BY id DESC"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


# ─── Entry point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    init_db()
    app.run(debug=True, port=5000)
