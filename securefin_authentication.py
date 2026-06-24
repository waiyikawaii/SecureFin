from flask import Flask, render_template, request, redirect, session
import sqlite3
import re
import logging
from argon2 import PasswordHasher

app = Flask(__name__)
app.secret_key = "change_this_secret_key_for_demo_only"

ph = PasswordHasher()

logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


def display_screen(page_name):
    return render_template(page_name)


def create_database():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def is_valid_email(email):
    pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
    return re.match(pattern, email)


def is_strong_password(password):
    return (
        len(password) >= 12
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"[0-9]", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


@app.route("/", methods=["GET", "POST"])
def user_sign_in():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute(
            "SELECT password_hash, role FROM users WHERE email = ?",
            (email,)
        )

        user = cursor.fetchone()
        conn.close()

        if user:
            try:
                ph.verify(user[0], password)

                session["email"] = email
                session["role"] = user[1]

                logging.info(f"Successful login: {email}")
                return redirect("/mfa")

            except:
                logging.warning(f"Failed login attempt: {email}")
                return display_screen("invalid_login.html")

        logging.warning(f"Failed login attempt: {email}")
        return display_screen("invalid_login.html")

    return display_screen("sign_in.html")


@app.route("/register", methods=["GET", "POST"])
def create_new_account():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if not is_valid_email(email):
            return render_template(
                "create_account.html",
                error_message="Invalid email format."
        )
        
        if password != confirm_password:
            return render_template(
                "create_account.html",
                error_message="Passwords do not match."
            )

        if not is_strong_password(password):
            return display_screen("weak_password.html")

        password_hash = ph.hash(password)

        try:
            conn = sqlite3.connect("users.db")
            cursor = conn.cursor()

            cursor.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
                (email, password_hash, "customer")
            )

            conn.commit()
            conn.close()

            logging.info(f"New account registered: {email}")
            return redirect("/")

        except sqlite3.IntegrityError:
            logging.warning(f"Duplicate registration attempt: {email}")
            return render_template(
                "create_account.html",
                error_message="Account already exists."
            )

    return display_screen("create_account.html")


@app.route("/mfa")
def verify_security_code():
    if "email" not in session:
        return redirect("/")

    return display_screen("otp_verification.html")


@app.route("/home")
def customer_portal():
    if "email" not in session:
        return redirect("/")

    return render_template(
        "customer_home.html",
        role=session.get("role")
    )

@app.route("/admin")
def administrator_panel():
    if "email" not in session:
        return redirect("/")

    if session.get("role") == "admin":
        return display_screen("management_panel.html")

    logging.warning(
        f"Unauthorised admin access attempt: {session.get('email')}"
    )
    return display_screen("access_denied.html")


@app.route("/logout")
def logout():
    logging.info(f"User logged out: {session.get('email')}")
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    print("Step 1")
    create_database()
    print("Step 2")
    print("="*50)
    print("SecureFin is now running.")
    print("Browse at:")
    print("http://127.0.0.1:8888")
    print("="*50)

    app.run(host="127.0.0.1", port=8888)
