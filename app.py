from flask import Flask, render_template, request, redirect, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp
import qrcode
import io
import base64

from database import create_tables, add_user, get_user_by_username

app = Flask(__name__)
app.secret_key = "change-this-secret-key"

create_tables()


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        master_password = request.form["master_password"]

        existing_user = get_user_by_username(username)
        if existing_user:
            return "Username already exists. Please go back and try another username."

        password_hash = generate_password_hash(master_password)
        mfa_secret = pyotp.random_base32()

        add_user(username, password_hash, mfa_secret)

        totp = pyotp.TOTP(mfa_secret)
        otp_uri = totp.provisioning_uri(
            name=username,
            issuer_name="SecurePass"
        )

        qr = qrcode.make(otp_uri)
        buffer = io.BytesIO()
        qr.save(buffer, format="PNG")
        qr_code = base64.b64encode(buffer.getvalue()).decode("utf-8")

        return render_template(
            "register.html",
            qr_code=qr_code,
            secret=mfa_secret,
            registered=True
        )

    return render_template("register.html", registered=False)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        master_password = request.form["master_password"]

        user = get_user_by_username(username)

        if user and check_password_hash(user["master_password_hash"], master_password):
            session["temp_user_id"] = user["id"]
            session["temp_username"] = user["username"]
            return redirect(url_for("mfa"))

        return "Invalid username or password."

    return render_template("login.html")


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    if "temp_user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        otp = request.form["otp"]
        user = get_user_by_username(session["temp_username"])

        totp = pyotp.TOTP(user["mfa_secret"])

        if totp.verify(otp):
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            session.pop("temp_user_id", None)
            session.pop("temp_username", None)

            return redirect(url_for("dashboard"))

        return "Invalid OTP. Please go back and try again."

    return render_template("mfa.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html", username=session["username"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
