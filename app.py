# app.py — final updated
import os
import json
import re
import base64
import hashlib
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from markupsafe import Markup

# Crypto libs
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Firebase admin
import firebase_admin
from firebase_admin import credentials, firestore

# ---------------- CONFIG ----------------
app = Flask(__name__)
app.secret_key = "replace_this_with_a_long_random_secret_2025"  # change for production

SERVICE_ACCOUNT_PATH = "serviceAccountKey.json"  # your Firebase admin JSON
ADMIN_EMAIL = "julugantimaansi@gmail.com"

USERS_COLLECTION = "users"
EMAILS_COLLECTION = "emails_encrypted"
URLS_COLLECTION = "urls_encrypted"

# ---------------- Firebase init ----------------
if not os.path.exists(SERVICE_ACCOUNT_PATH):
    raise FileNotFoundError(f"Missing Firebase service account JSON: {SERVICE_ACCOUNT_PATH}")

cred = credentials.Certificate(SERVICE_ACCOUNT_PATH)
if not firebase_admin._apps:
    firebase_admin.initialize_app(cred)
db = firestore.client()

#  RSA Key Auto-generation
KEYS_DIR = "keys"
os.makedirs(KEYS_DIR, exist_ok=True)
PRIVATE_KEY_FILE = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_FILE = os.path.join(KEYS_DIR, "public_key.pem")

if not (os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE)):
    # generate RSA keypair
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

with open(PRIVATE_KEY_FILE, "rb") as f:
    PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
with open(PUBLIC_KEY_FILE, "rb") as f:
    PUBLIC_KEY = serialization.load_pem_public_key(f.read())

#  Hybrid helpers
def hybrid_encrypt_and_sign(plaintext: str):
    if plaintext is None:
        return {}
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)

    encrypted_key = PUBLIC_KEY.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    signature = PRIVATE_KEY.sign(
        plaintext.encode("utf-8"),
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return {
        "encrypted_key_b64": base64.b64encode(encrypted_key).decode("utf-8"),
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8"),
        "signature_b64": base64.b64encode(signature).decode("utf-8"),
    }

def hybrid_decrypt_and_verify(enc_key_b64, nonce_b64, ciphertext_b64, signature_b64):
    try:
        if not enc_key_b64:
            return ("", False)
        enc_key = base64.b64decode(enc_key_b64)
        aes_key = PRIVATE_KEY.decrypt(
            enc_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(base64.b64decode(nonce_b64), base64.b64decode(ciphertext_b64), associated_data=None).decode("utf-8")
        sig_ok = False
        try:
            PUBLIC_KEY.verify(
                base64.b64decode(signature_b64),
                plaintext.encode("utf-8"),
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            sig_ok = True
        except Exception:
            sig_ok = False
        return plaintext, sig_ok
    except Exception as e:
        return (f"<decryption error: {str(e)}>", False)

# Analyzer rules 
PHISHING_KEYWORDS = ["verify","update","password","login","confirm","claim","urgent","immediately","click here","free","bank","prize"]
SUSPICIOUS_TLDS = [".xyz", ".top", ".pw", ".site", ".ml", ".cf"]

def extract_urls_from_text(text):
    return re.findall(r'(https?://[^\s]+)', text or "")

def analyze_email_text(email_text):
    text_lower = (email_text or "").lower()
    matched = [k for k in PHISHING_KEYWORDS if k in text_lower]
    urls = extract_urls_from_text(email_text)
    reasons = []
    if matched:
        reasons.append(f"Found suspicious keywords: {', '.join(sorted(set(matched)))}")
    for u in urls:
        for tld in SUSPICIOUS_TLDS:
            if tld in u.lower():
                reasons.append(f"Suspicious TLD '{tld}' => {u}")
        if re.search(r'http[s]?://\d{1,3}(?:\.\d{1,3}){3}', u):
            reasons.append(f"URL contains raw IP => {u}")
    score = min(100, len(matched)*15 + len(reasons)*10)
    score = max(score, 10) if reasons else 0
    label = "Phishing" if score >= 40 else ("Suspicious" if score >= 15 else "Safe")
    highlighted = Markup(re.sub("|".join(re.escape(k) for k in matched), lambda m: f"<mark>{m.group(0)}</mark>", email_text or "", flags=re.IGNORECASE)) if matched else Markup(email_text or "")
    return {"label": label, "score": score, "reasons": reasons, "urls": urls, "highlighted_text": highlighted}

def analyze_url_text(url_text):
    host = (url_text or "").lower()
    reasons = []
    for tld in SUSPICIOUS_TLDS:
        if tld in host:
            reasons.append(f"Domain uses suspicious TLD '{tld}'")
    if re.search(r'http[s]?://\d{1,3}(?:\.\d{1,3}){3}', host):
        reasons.append("URL contains raw IP address")
    for kw in ["login","secure","update","verify","account","bank","free","prize"]:
        if kw in host:
            reasons.append(f"Domain contains phishing-like word '{kw}'")
    score = min(100, len(reasons)*15)
    label = "Phishing" if score >= 40 else ("Suspicious" if score >= 15 else "Safe")
    return {"label": label, "score": score, "reasons": reasons, "url": url_text, "host": host}

#  Local fallback helpers
USERS_FILE = "local_users.json"
RESULTS_FILE = "local_results.json"

def ensure_local_files():
    if not os.path.exists(USERS_FILE):
        with open(USERS_FILE, "w", encoding="utf-8") as f:
            json.dump({}, f)
    if not os.path.exists(RESULTS_FILE):
        with open(RESULTS_FILE, "w", encoding="utf-8") as f:
            json.dump([], f)

def local_get_user(email):
    ensure_local_files()
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        users = json.load(f)
    return users.get(email)

def local_save_user(email, password_hash, is_admin=False):
    ensure_local_files()
    with open(USERS_FILE, "r+", encoding="utf-8") as f:
        users = json.load(f)
        users[email] = {"password": password_hash, "isAdmin": is_admin}
        f.seek(0); f.truncate(); json.dump(users, f, indent=2)

def local_save_result(entry):
    ensure_local_files()
    with open(RESULTS_FILE, "r+", encoding="utf-8") as f:
        results = json.load(f)
        results.append(entry)
        f.seek(0); f.truncate(); json.dump(results, f, indent=2)

# ---------------- Ensure admin user exists ----------------
def ensure_admin_user(password_plain="Maansi@123"):
    pwd_hash = generate_password_hash(password_plain)
    try:
        doc = db.collection(USERS_COLLECTION).document(ADMIN_EMAIL).get()
        if not doc.exists:
            db.collection(USERS_COLLECTION).document(ADMIN_EMAIL).set({"password": pwd_hash, "isAdmin": True})
    except Exception:
        u = local_get_user(ADMIN_EMAIL)
        if not u:
            local_save_user(ADMIN_EMAIL, pwd_hash, is_admin=True)

ensure_admin_user()

# ---------------- Routes: auth ----------------
@app.route("/")
def home():
    if "user_email" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/signup", methods=["GET","POST"])
def signup():
    message = ""
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","").strip()
        if not email or not password:
            message = "Enter both email and password"
        else:
            pwd_hash = generate_password_hash(password)
            try:
                db.collection(USERS_COLLECTION).document(email).set({"password": pwd_hash, "isAdmin": email==ADMIN_EMAIL})
            except Exception:
                local_save_user(email, pwd_hash, is_admin=(email==ADMIN_EMAIL))
            return redirect(url_for("login"))
    return render_template("signup.html", message=message)

@app.route("/login", methods=["GET","POST"])
def login():
    message = ""
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","").strip()
        if not email or not password:
            message = "Enter both fields"
        else:
            authenticated = False
            try:
                doc = db.collection(USERS_COLLECTION).document(email).get()
                if doc.exists:
                    data = doc.to_dict()
                    if check_password_hash(data.get("password",""), password):
                        authenticated = True
            except Exception:
                u = local_get_user(email)
                if u and check_password_hash(u.get("password",""), password):
                    authenticated = True
            if authenticated:
                session["user_email"] = email
                return redirect(url_for("dashboard"))
            message = "Invalid credentials"
    return render_template("login.html", message=message)

@app.route("/logout")
def logout():
    session.pop("user_email", None)
    return redirect(url_for("login"))

# ---------------- Dashboard ----------------
@app.route("/dashboard")
def dashboard():
    if "user_email" not in session:
        return redirect(url_for("login"))
    email = session["user_email"]
    is_admin = False
    try:
        doc = db.collection(USERS_COLLECTION).document(email).get()
        if doc.exists:
            is_admin = bool(doc.to_dict().get("isAdmin", False))
    except Exception:
        u = local_get_user(email)
        if u:
            is_admin = bool(u.get("isAdmin", False))
    return render_template("dashboard.html", username=email, is_admin=is_admin)

# ---------------- Email analyzer ----------------
@app.route("/email", methods=["GET","POST"])
def email_page():
    if "user_email" not in session:
        return redirect(url_for("login"))
    result = None
    if request.method == "POST":
        text = request.form.get("email_text","").strip()
        result = analyze_email_text(text)
        sha256_hash = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""
        enc = hybrid_encrypt_and_sign(text) if text else {}
        payload = {
            "user": session["user_email"],
            "type": "email",
            "timestamp": datetime.utcnow(),
            "email_hash": sha256_hash,
            "email_encrypted_key": enc.get("encrypted_key_b64"),
            "email_nonce": enc.get("nonce_b64"),
            "email_encrypted": enc.get("ciphertext_b64"),
            "email_signature": enc.get("signature_b64"),
            "email_analysis": result
        }
        try:
            db.collection(EMAILS_COLLECTION).add(payload)
        except Exception:
            local_save_result(payload)
    return render_template("email_analyzer.html", username=session.get("user_email"), result=result)

# ---------------- URL analyzer ----------------
@app.route("/url", methods=["GET","POST"])
def url_page():
    if "user_email" not in session:
        return redirect(url_for("login"))
    result = None
    if request.method == "POST":
        text = request.form.get("url_text","").strip()
        result = analyze_url_text(text)
        sha256_hash = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""
        enc = hybrid_encrypt_and_sign(text) if text else {}
        payload = {
            "user": session["user_email"],
            "type": "url",
            "timestamp": datetime.utcnow(),
            "url_hash": sha256_hash,
            "url_encrypted_key": enc.get("encrypted_key_b64"),
            "url_nonce": enc.get("nonce_b64"),
            "url_encrypted": enc.get("ciphertext_b64"),
            "url_signature": enc.get("signature_b64"),
            "url_analysis": result
        }
        try:
            db.collection(URLS_COLLECTION).add(payload)
        except Exception:
            local_save_result(payload)
    return render_template("url_analyzer.html", username=session.get("user_email"), result=result)

# ---------------- Admin panel ----------------
@app.route("/admin", methods=["GET"])
def admin_panel():
    if "user_email" not in session:
        return redirect(url_for("login"))
    if session.get("user_email") != ADMIN_EMAIL:
        return "Forbidden — admin only", 403

    docs_out = []
    for col in (EMAILS_COLLECTION, URLS_COLLECTION):
        try:
            docs = db.collection(col).order_by("timestamp", direction=firestore.Query.DESCENDING).stream()
            for d in docs:
                rec = d.to_dict()
                # add metadata and attempt decrypt
                rec_display = dict(rec)  # shallow copy
                rec_display["_decrypted_email"] = None
                rec_display["_decrypted_url"] = None
                rec_display["_email_signature_ok"] = False
                rec_display["_url_signature_ok"] = False
                try:
                    if rec.get("email_encrypted"):
                        pt, ok = hybrid_decrypt_and_verify(rec.get("email_encrypted_key"), rec.get("email_nonce"), rec.get("email_encrypted"), rec.get("email_signature"))
                        rec_display["_decrypted_email"] = pt
                        rec_display["_email_signature_ok"] = ok
                    if rec.get("url_encrypted"):
                        pt2, ok2 = hybrid_decrypt_and_verify(rec.get("url_encrypted_key"), rec.get("url_nonce"), rec.get("url_encrypted"), rec.get("url_signature"))
                        rec_display["_decrypted_url"] = pt2
                        rec_display["_url_signature_ok"] = ok2
                except Exception as e:
                    # attach error message
                    if not rec_display["_decrypted_email"]:
                        rec_display["_decrypted_email"] = f"<decryption error: {e}>"
                    if not rec_display["_decrypted_url"]:
                        rec_display["_decrypted_url"] = f"<decryption error: {e}>"
                docs_out.append(rec_display)
        except Exception:
            pass

    # Read public key and fingerprint to display on admin page
    try:
        with open(PUBLIC_KEY_FILE, "rb") as f:
            pub_bytes = f.read()
            pub_pem = pub_bytes.decode("utf-8")
            fingerprint = hashlib.sha256(pub_bytes).hexdigest()
            fingerprint_fmt = ":".join(fingerprint[i:i+4] for i in range(0, len(fingerprint), 4))
    except Exception as e:
        pub_pem = f"Error reading public key: {e}"
        fingerprint_fmt = "N/A"

    private_exists = os.path.exists(PRIVATE_KEY_FILE)

    return render_template("admin.html", username=session.get("user_email"), results=docs_out, public_key_pem=pub_pem, fingerprint=fingerprint_fmt, private_exists=private_exists)

# ---------------- Admin keys download ----------------
@app.route("/admin/download_private", methods=["GET"])
def admin_download_private():
    if "user_email" not in session:
        return redirect(url_for("login"))
    if session.get("user_email") != ADMIN_EMAIL:
        return "Forbidden — admin only", 403
    if not os.path.exists(PRIVATE_KEY_FILE):
        return "Private key not found on server.", 404
    # send file to admin
    return send_file(PRIVATE_KEY_FILE, as_attachment=True, download_name="private_key.pem", mimetype="application/x-pem-file")

# ---------------- Run ----------------
if __name__ == "__main__":
    ensure_local_files()
    app.run(debug=True)
