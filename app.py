from flask import Flask, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta, timezone
import re

app = Flask(__name__)
app.secret_key = "dev"

utc = timezone.utc

# globalne ustawienia (admin może zmieniać)
settings = {
    "policy_enabled": True,   # włącz/wyłącz ograniczenia haseł
    "policy_id": 1,           # 1..10 (zadanie indywidualne)
    "default_expiry_days": 30 # domyślnie ile dni ważne hasło
}

def now_utc():
    return datetime.now(tz=utc)

def parse_int(s, default):
    try:
        return int(s)
    except:
        return default

# po wylogowaniu/back/reload nie trzymamy cache (żeby nie zostawały dane w formularzach)
@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

# minimalna "baza" w pamięci
users = {
    "ADMIN": {
        "full_name": "administrator",
        "role": "admin",
        "blocked": False,
        "first_login": False,
        "password_hash": generate_password_hash("admin123!"),
        "password_history": [],
        "password_changed_at": now_utc(),
        "expiry_days": settings["default_expiry_days"],
    },
    "user1": {
        "full_name": "user one",
        "role": "user",
        "blocked": False,
        "first_login": True,
        "password_hash": generate_password_hash("temp123!"),
        "password_history": [],
        "password_changed_at": now_utc(),
        "expiry_days": settings["default_expiry_days"],
    },
}

# ---------------- ui helpers ----------------

def page(title: str, body_html: str) -> str:
    return f"""
    <!doctype html>
    <html lang="pl">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{title}</title>
    </head>
    <body style="
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        background: #0b1220;
        color: #e5e7eb;
        font-family: system-ui, -apple-system, 'segoe ui', roboto, ubuntu, cantarell, sans-serif;
    ">
        <div style="
            width: 420px;
            background: rgba(2, 6, 23, 0.9);
            border: 1px solid rgba(148, 163, 184, 0.15);
            border-radius: 16px;
            padding: 22px;
            box-shadow: 0 20px 60px rgba(0,0,0,.55);
        ">
            <div style="display:flex; align-items: baseline; justify-content: space-between; gap: 12px;">
                <h2 style="margin:0; font-size: 18px;">{title}</h2>
                <span style="opacity:.65; font-size: 12px;">cyber</span>
            </div>

            <div style="margin-top: 14px;">
                {body_html}
            </div>

            <style>
                input, select {{
                    width: 100%;
                    box-sizing: border-box;
                    padding: 10px 12px;
                    margin-top: 6px;
                    border-radius: 10px;
                    border: 1px solid rgba(148, 163, 184, 0.2);
                    background: rgba(15, 23, 42, 0.8);
                    color: #e5e7eb;
                    outline: none;
                }}
                input:focus, select:focus {{
                    border-color: rgba(99, 102, 241, 0.65);
                    box-shadow: 0 0 0 4px rgba(99, 102, 241, 0.12);
                }}
                button {{
                    width: 100%;
                    padding: 10px 12px;
                    border-radius: 10px;
                    border: 1px solid rgba(99, 102, 241, 0.55);
                    background: rgba(99, 102, 241, 0.2);
                    color: #e5e7eb;
                    cursor: pointer;
                    font-weight: 600;
                }}
                button:hover {{ background: rgba(99, 102, 241, 0.28); }}
                a {{ color: rgba(165, 180, 252, 0.95); text-decoration: none; }}
                a:hover {{ text-decoration: underline; }}
                .muted {{ opacity: .75; font-size: 12px; line-height: 1.35; }}
                .row {{ margin-top: 12px; }}
                .error {{
                    padding: 10px 12px;
                    border-radius: 12px;
                    border: 1px solid rgba(239, 68, 68, 0.35);
                    background: rgba(239, 68, 68, 0.10);
                    color: #fecaca;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 10px;
                    font-size: 12px;
                }}
                td, th {{
                    border-bottom: 1px solid rgba(148, 163, 184, 0.12);
                    padding: 8px 6px;
                    text-align: left;
                    vertical-align: top;
                }}
                .pill {{
                    display: inline-block;
                    padding: 2px 8px;
                    border-radius: 999px;
                    border: 1px solid rgba(148, 163, 184, 0.2);
                    background: rgba(15, 23, 42, 0.7);
                    font-size: 11px;
                    opacity: .9;
                }}
            </style>
        </div>
    </body>
    </html>
    """

def error_page(msg: str, back_href: str) -> str:
    return page("błąd", f"""
        <div class="error">{msg}</div>
        <div class="row"><a href="{back_href}">wróć</a></div>
    """)

# ---------------- password policy + expiry ----------------

special_re = r"[!@#$%^&*()_\-+=\[\]{};:'\",.<>/?\\|`~]"

def policy_ok(pw: str) -> bool:
    pid = settings["policy_id"]
    if not settings["policy_enabled"]:
        return True

    if pid == 1:
        return len(pw) >= 8 and re.search(r"[A-Z]", pw) and re.search(special_re, pw)
    if pid == 2:
        return len(pw) >= 12 and re.search(r"\d", pw) and re.search(special_re, pw)
    if pid == 3:
        return len(set(pw)) == len(pw)
    if pid == 4:
        return re.search(r"[A-Z]", pw) and len(re.findall(r"\d", pw)) >= 2
    if pid == 5:
        return re.search(r"[a-z]", pw) and re.search(special_re, pw)
    if pid == 6:
        return len(pw) >= 14 and re.search(r"\d", pw)
    if pid == 7:
        return re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw) and len(re.findall(r"\d", pw)) >= 3
    if pid == 8:
        return re.fullmatch(rf"(?:\d|{special_re})+", pw) is not None
    if pid == 9:
        return re.fullmatch(rf"(?:[A-Z]|[a-z]|{special_re})+", pw) is not None
    if pid == 10:
        return re.fullmatch(r"(?:[a-z]|\d)+", pw) is not None

    return True

def is_expired(user: dict) -> bool:
    days = user.get("expiry_days", settings["default_expiry_days"])
    changed_at = user.get("password_changed_at")
    if not changed_at:
        return True
    return now_utc() >= (changed_at + timedelta(days=days))

def is_in_history(user: dict, new_pw: str) -> bool:
    if check_password_hash(user["password_hash"], new_pw):
        return True
    for h in user.get("password_history", []):
        if check_password_hash(h, new_pw):
            return True
    return False

def set_new_password(username: str, new_pw: str):
    u = users[username]
    u.setdefault("password_history", []).append(u["password_hash"])
    u["password_hash"] = generate_password_hash(new_pw)
    u["password_changed_at"] = now_utc()
    u["first_login"] = False

# ---------------- auth helpers ----------------

def current_user():
    uname = session.get("user")
    if not uname or uname not in users:
        return None, None
    return uname, users[uname]

def require_login():
    uname, u = current_user()
    if not u:
        return None
    return u

def require_admin():
    uname, u = current_user()
    if not u:
        return None
    if u["role"] != "admin":
        return None
    return u

# ---------------- routes ----------------

@app.get("/")
def login_form():
    return page("logowanie", """
        <form method="post" action="/login" autocomplete="off">
            <div class="row">
                <label>login</label>
                <input name="username" autocomplete="off">
            </div>

            <div class="row">
                <label>hasło</label>
                <input name="password" type="password" autocomplete="new-password">
            </div>

            <div class="row">
                <button type="submit">zaloguj</button>
            </div>

            <p class="muted" style="margin: 12px 0 0;">
                test: admin to zawsze <b>ADMIN</b> (hasło: admin123!)<br>
                user testowy: user1 / temp123!
            </p>
        </form>
    """)

@app.post("/login")
def login():
    uname = request.form.get("username", "").strip()
    pw = request.form.get("password", "")

    if uname not in users or not check_password_hash(users[uname]["password_hash"], pw):
        return "login lub hasło niepoprawny", 401

    if users[uname]["blocked"]:
        return "konto zablokowane", 403

    session["user"] = uname

    if users[uname]["first_login"] or is_expired(users[uname]):
        return redirect("/change?forced=1")

    return redirect("/panel")

@app.get("/panel")
def panel():
    u = require_login()
    if not u:
        return redirect("/")

    uname, _ = current_user()
    role = u["role"]

    extra = ""
    if role == "admin":
        extra = "<div class='row'><a href='/admin'>panel admina</a></div>"

    exp = "tak" if is_expired(u) else "nie"

    return page("panel", f"""
        <p style="margin:0 0 8px;">
            zalogowany jako <b>{uname}</b> <span class="pill">{role}</span>
        </p>
        <p class="muted" style="margin:0 0 12px;">
            pełna nazwa: {u.get("full_name","")}<br>
            hasło wygasło: {exp}
        </p>

        <div class="row"><a href="/change">zmień hasło</a></div>
        {extra}
        <div class="row"><a href="/logout">wyloguj</a></div>
    """)

@app.route("/change", methods=["GET", "POST"])
def change_password():
    u = require_login()
    if not u:
        return redirect("/")

    uname, u = current_user()
    forced = request.args.get("forced", "0") == "1"
    must_change = forced or u["first_login"] or is_expired(u)

    if request.method == "POST":
        old_pw = request.form.get("old", "")
        p1 = request.form.get("p1", "")
        p2 = request.form.get("p2", "")

        if not check_password_hash(u["password_hash"], old_pw):
            return error_page("stare hasło niepoprawne", "/change" + ("?forced=1" if must_change else ""))

        if p1 != p2:
            return error_page("hasła nie są takie same", "/change" + ("?forced=1" if must_change else ""))

        if settings["policy_enabled"] and not policy_ok(p1):
            return error_page("hasło nie spełnia wymagań (polityka hasła)", "/change" + ("?forced=1" if must_change else ""))

        if is_in_history(u, p1):
            return error_page("nowe hasło musi różnić się od wszystkich poprzednich", "/change" + ("?forced=1" if must_change else ""))

        set_new_password(uname, p1)
        return redirect("/panel")

    info = "wymagana zmiana hasła (pierwsze logowanie lub wygaśnięcie)" if must_change else "zmiana hasła"

    return page("zmiana hasła", f"""
        <p class="muted" style="margin:0 0 12px;">{info}</p>

        <form method="post" autocomplete="off">
            <div class="row">
                <label>stare hasło</label>
                <input name="old" type="password" autocomplete="off">
            </div>

            <div class="row">
                <label>nowe hasło</label>
                <input name="p1" type="password" autocomplete="off">
            </div>

            <div class="row">
                <label>powtórz nowe</label>
                <input name="p2" type="password" autocomplete="off">
            </div>

            <div class="row">
                <button type="submit">zmień</button>
            </div>
        </form>

        <div class="row"><a href="/panel">wróć do panelu</a></div>
        <p class="muted" style="margin: 12px 0 0;">
            polityka: {'włączona' if settings['policy_enabled'] else 'wyłączona'} (id: {settings['policy_id']})<br>
            po wygaśnięciu hasło nie może powtarzać żadnego poprzedniego
        </p>
    """)

@app.get("/admin")
def admin_panel():
    a = require_admin()
    if not a:
        return redirect("/")

    rows = []
    for uname, u in users.items():
        rows.append(f"""
        <tr>
            <td><b>{uname}</b><br><span class="muted">{u.get('full_name','')}</span></td>
            <td>{u['role']}</td>
            <td>{'tak' if u['blocked'] else 'nie'}</td>
            <td>{'tak' if is_expired(u) else 'nie'}</td>
        </tr>
        """)

    return page("panel admina", f"""
        <p class="muted" style="margin:0 0 12px;">
            polityka haseł: <b>{'włączona' if settings['policy_enabled'] else 'wyłączona'}</b>,
            id: <b>{settings['policy_id']}</b>,
            domyślna ważność: <b>{settings['default_expiry_days']}</b> dni
        </p>

        <div class="row"><a href="/admin/settings">ustawienia (polityka/ważność)</a></div>
        <div class="row"><a href="/admin/add">dodaj użytkownika</a></div>

        <table>
            <tr><th>użytkownik</th><th>rola</th><th>blokada</th><th>wygasło</th></tr>
            {''.join(rows)}
        </table>

        <div class="row"><a href="/admin/edit">modyfikuj użytkownika</a></div>
        <div class="row"><a href="/admin/block">blokuj/odblokuj</a></div>
        <div class="row"><a href="/admin/delete">usuń użytkownika</a></div>

        <div class="row"><a href="/panel">wróć</a></div>
    """)

@app.route("/admin/settings", methods=["GET", "POST"])
def admin_settings():
    a = require_admin()
    if not a:
        return redirect("/")

    if request.method == "POST":
        settings["policy_enabled"] = (request.form.get("policy_enabled") == "on")
        settings["policy_id"] = max(1, min(10, parse_int(request.form.get("policy_id"), settings["policy_id"])))
        settings["default_expiry_days"] = max(1, parse_int(request.form.get("default_expiry_days"), settings["default_expiry_days"]))
        return redirect("/admin")

    options = "".join([f"<option value='{i}' {'selected' if i==settings['policy_id'] else ''}>{i}</option>" for i in range(1,11)])

    return page("ustawienia", f"""
        <form method="post">
            <div class="row">
                <label><input type="checkbox" name="policy_enabled" {'checked' if settings['policy_enabled'] else ''} style="width:auto; margin-right:8px;">włącz ograniczenia haseł</label>
            </div>

            <div class="row">
                <label>id zadania (1-10)</label>
                <select name="policy_id">{options}</select>
            </div>

            <div class="row">
                <label>domyślna ważność hasła (dni)</label>
                <input name="default_expiry_days" value="{settings['default_expiry_days']}">
            </div>

            <div class="row"><button>zapisz</button></div>
        </form>

        <div class="row"><a href="/admin">wróć</a></div>
    """)

@app.route("/admin/add", methods=["GET", "POST"])
def admin_add():
    a = require_admin()
    if not a:
        return redirect("/")

    if request.method == "POST":
        uname = request.form.get("username","").strip()
        full_name = request.form.get("full_name","").strip()
        temp_pw = request.form.get("temp_pw","")
        role = request.form.get("role","user")

        if not uname or uname in users:
            return error_page("błędna nazwa użytkownika albo już istnieje", "/admin/add")

        if role not in ["user", "admin"]:
            role = "user"

        users[uname] = {
            "full_name": full_name or uname,
            "role": role,
            "blocked": False,
            "first_login": True,
            "password_hash": generate_password_hash(temp_pw or "temp123!"),
            "password_history": [],
            "password_changed_at": now_utc(),
            "expiry_days": settings["default_expiry_days"],
        }
        return redirect("/admin")

    return page("dodaj użytkownika", """
        <form method="post" autocomplete="off">
            <div class="row">
                <label>username</label>
                <input name="username" autocomplete="off">
            </div>

            <div class="row">
                <label>pełna nazwa</label>
                <input name="full_name" autocomplete="off">
            </div>

            <div class="row">
                <label>hasło startowe (tymczasowe)</label>
                <input name="temp_pw" type="password" autocomplete="off">
            </div>

            <div class="row">
                <label>rola</label>
                <select name="role">
                    <option value="user" selected>user</option>
                    <option value="admin">admin</option>
                </select>
            </div>

            <div class="row"><button>dodaj</button></div>
        </form>
        <div class="row"><a href="/admin">wróć</a></div>
    """)

@app.route("/admin/edit", methods=["GET", "POST"])
def admin_edit():
    a = require_admin()
    if not a:
        return redirect("/")

    if request.method == "POST":
        uname = request.form.get("username","").strip()
        if uname not in users:
            return error_page("nie ma takiego użytkownika", "/admin/edit")

        full_name = request.form.get("full_name","").strip()
        role = request.form.get("role","").strip()
        expiry_days = request.form.get("expiry_days","").strip()
        reset_first = request.form.get("reset_first") == "on"

        if full_name:
            users[uname]["full_name"] = full_name

        if role in ["user","admin"]:
            users[uname]["role"] = role

        if expiry_days:
            users[uname]["expiry_days"] = max(1, parse_int(expiry_days, users[uname].get("expiry_days", settings["default_expiry_days"])))

        if reset_first:
            users[uname]["first_login"] = True

        return redirect("/admin")

    return page("modyfikuj użytkownika", f"""
        <form method="post" autocomplete="off">
            <div class="row">
                <label>username</label>
                <input name="username" placeholder="np. user1" autocomplete="off">
            </div>

            <div class="row">
                <label>pełna nazwa (opcjonalnie)</label>
                <input name="full_name" autocomplete="off">
            </div>

            <div class="row">
                <label>rola (opcjonalnie)</label>
                <select name="role">
                    <option value="">(bez zmian)</option>
                    <option value="user">user</option>
                    <option value="admin">admin</option>
                </select>
            </div>

            <div class="row">
                <label>ważność hasła (dni, opcjonalnie)</label>
                <input name="expiry_days" placeholder="{settings['default_expiry_days']}" autocomplete="off">
            </div>

            <div class="row">
                <label><input type="checkbox" name="reset_first" style="width:auto; margin-right:8px;">wymuś zmianę hasła przy następnym logowaniu</label>
            </div>

            <div class="row"><button>zapisz</button></div>
        </form>

        <div class="row"><a href="/admin">wróć</a></div>
    """)

@app.route("/admin/block", methods=["GET", "POST"])
def admin_block():
    a = require_admin()
    if not a:
        return redirect("/")

    if request.method == "POST":
        uname = request.form.get("username","").strip()
        if uname not in users:
            return error_page("nie ma takiego użytkownika", "/admin/block")
        if uname == "ADMIN":
            return error_page("nie blokuj ADMIN", "/admin/block")

        action = request.form.get("action","block")
        users[uname]["blocked"] = (action == "block")
        return redirect("/admin")

    return page("blokuj / odblokuj", """
        <form method="post" autocomplete="off">
            <div class="row">
                <label>username</label>
                <input name="username" placeholder="np. user1" autocomplete="off">
            </div>

            <div class="row">
                <label>akcja</label>
                <select name="action">
                    <option value="block" selected>blokuj</option>
                    <option value="unblock">odblokuj</option>
                </select>
            </div>

            <div class="row"><button>wykonaj</button></div>
        </form>

        <div class="row"><a href="/admin">wróć</a></div>
    """)

@app.route("/admin/delete", methods=["GET", "POST"])
def admin_delete():
    a = require_admin()
    if not a:
        return redirect("/")

    if request.method == "POST":
        uname = request.form.get("username","").strip()
        if uname not in users:
            return error_page("nie ma takiego użytkownika", "/admin/delete")
        if uname == "ADMIN":
            return error_page("nie usuwaj ADMIN", "/admin/delete")

        del users[uname]
        return redirect("/admin")

    return page("usuń użytkownika", """
        <form method="post" autocomplete="off">
            <div class="row">
                <label>username</label>
                <input name="username" placeholder="np. user1" autocomplete="off">
            </div>

            <div class="row">
                <button>usuń</button>
            </div>

            <p class="muted" style="margin: 10px 0 0;">
                uwaga: usuwa z pamięci (bez bazy)
            </p>
        </form>

        <div class="row"><a href="/admin">wróć</a></div>
    """)

@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(debug=True)
