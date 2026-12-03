import os, uuid, base64, hashlib
from io import BytesIO
from flask import Flask, render_template, request, redirect, url_for, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import sqlite3

app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def get_db():
    conn = sqlite3.connect("goprovide.db")
    conn.row_factory = sqlite3.Row
    return conn

with get_db() as db:
    cols = [row["name"] for row in db.execute("PRAGMA table_info(files)").fetchall()]
    if cols and "folder_id" not in cols:
        db.execute("DROP TABLE IF EXISTS files")
        db.execute("DROP TABLE IF EXISTS vaults")

    db.execute("""
        CREATE TABLE IF NOT EXISTS folders (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            folder_id TEXT,
            stored_name TEXT,
            filename TEXT,
            mimetype TEXT
        )
    """)

def make_cipher(user_key: str) -> Fernet:
    digest = hashlib.sha256(user_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))

def save_encrypted_files(folder_id, user_key, uploaded_files):
    cipher = make_cipher(user_key)
    with get_db() as db:
        for file in uploaded_files:
            if file and file.filename:
                encrypted_bytes = cipher.encrypt(file.read())
                stored_name = f"{uuid.uuid4().hex}.enc"
                with open(os.path.join(UPLOAD_FOLDER, stored_name), "wb") as f:
                    f.write(encrypted_bytes)
                db.execute(
                    "INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                    (uuid.uuid4().hex, folder_id, stored_name, file.filename, file.mimetype)
                )

@app.route("/", methods=["GET", "POST"])
def index():
    error = None
    if request.method == "POST":
        form_type = request.form.get("form_type")

        # 1. MAKE FOLDER
        if form_type == "make_folder":
            folder_name = request.form.get("folder_name", "").strip() or "Private Folder"
            user_key = request.form.get("access_key", "").strip()
            uploaded_files = request.files.getlist("media")

            if not user_key:
                return "Secret key is required.", 400

            folder_id = uuid.uuid4().hex[:8].upper()
            with get_db() as db:
                db.execute(
                    "INSERT INTO folders (id, name, key_hash) VALUES (?, ?, ?)",
                    (folder_id, folder_name, generate_password_hash(user_key))
                )

            save_encrypted_files(folder_id, user_key, uploaded_files)
            return redirect(url_for("view_folder", folder_id=folder_id))

        # 2. VIEW FOLDER (Direct unlock from Home modal)
        elif form_type == "view_folder":
            folder_query = request.form.get("folder_id", "").strip()
            entered_key = request.form.get("access_key", "").strip()

            with get_db() as db:
                folder = db.execute(
                    "SELECT * FROM folders WHERE UPPER(id) = UPPER(?) OR LOWER(name) = LOWER(?)",
                    (folder_query, folder_query)
                ).fetchone()

                if not folder:
                    error = "Folder not found. Check the Folder ID or Name."
                elif not check_password_hash(folder["key_hash"], entered_key):
                    error = "Wrong secret key for this folder!"
                else:
                    files = db.execute("SELECT * FROM files WHERE folder_id = ?", (folder["id"],)).fetchall()
                    return render_template("view.html", folder=folder, unlocked=True, files=files, key=entered_key)

    with get_db() as db:
        folders = db.execute("SELECT id, name FROM folders ORDER BY created_at DESC").fetchall()

    return render_template("index.html", folders=folders, error=error)

@app.route("/f/<folder_id>", methods=["GET", "POST"])
def view_folder(folder_id):
    with get_db() as db:
        folder = db.execute("SELECT * FROM folders WHERE id = ?", (folder_id,)).fetchone()
        if not folder:
            return "Private folder not found.", 404

        if request.method == "POST":
            entered_key = request.form.get("access_key", "").strip()
            action = request.form.get("action", "unlock")

            if not check_password_hash(folder["key_hash"], entered_key):
                return render_template("view.html", folder=folder, unlocked=False, error="Incorrect secret key!")

            if action == "add_files":
                new_files = request.files.getlist("media")
                save_encrypted_files(folder_id, entered_key, new_files)

            files = db.execute("SELECT * FROM files WHERE folder_id = ?", (folder_id,)).fetchall()
            return render_template("view.html", folder=folder, unlocked=True, files=files, key=entered_key)

    return render_template("view.html", folder=folder, unlocked=False)

@app.route("/media/<file_id>")
def serve_media(file_id):
    user_key = request.args.get("key", "")
    with get_db() as db:
        file_row = db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
        if not file_row:
            abort(404)
        folder = db.execute("SELECT * FROM folders WHERE id = ?", (file_row["folder_id"],)).fetchone()

    if not check_password_hash(folder["key_hash"], user_key):
        abort(403)

    with open(os.path.join(UPLOAD_FOLDER, file_row["stored_name"]), "rb") as f:
        decrypted_bytes = make_cipher(user_key).decrypt(f.read())

    return send_file(BytesIO(decrypted_bytes), mimetype=file_row["mimetype"])

if __name__ == "__main__":
    app.run(debug=True)