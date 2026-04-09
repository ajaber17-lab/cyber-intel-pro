import hashlib
import os
import re
import numpy as np
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy

# AI
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier

# =========================
# 🔧 APP
# =========================

app = Flask(__name__)
app.secret_key = "cyber_intel_pro_secure_2026"

# =========================
# 🗄️ DB
# =========================

base_dir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(base_dir, 'cyber_intelligence.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# =========================
# 📦 MODELS
# =========================

class ScanReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(255))
    type = db.Column(db.String(50))
    is_malicious = db.Column(db.Boolean)
    threat_type = db.Column(db.String(100))
    score = db.Column(db.Integer)
    timestamp = db.Column(db.String(50))
    md5_hash = db.Column(db.String(100))

class TrainingData(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    feature_string = db.Column(db.Text)
    label = db.Column(db.Boolean)

class Term(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100))
    description = db.Column(db.Text)

class Blacklist(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(255))
    type = db.Column(db.String(50))

# =========================
# 🧠 AI ENGINE
# =========================

vectorizer = CountVectorizer()
ml_model = LogisticRegression(max_iter=200)
dl_model = MLPClassifier(hidden_layer_sizes=(32, 16, 8), max_iter=700)

# 🔥 cache
ml_model_trained = None
vectorizer_trained = None
dl_model_trained = None

# =========================
# 🔍 FEATURES
# =========================

def extract_advanced_features(url):
    parsed = urlparse(url)
    domain = parsed.netloc

    return [
        len(url),
        len(domain),
        domain.count('.'),
        url.count('-'),
        url.count('@'),
        1 if parsed.scheme == "https" else 0,
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', domain) else 0,
        sum(word in url.lower() for word in ["login","verify","bank","secure","account"]),
        len(parsed.path),
        len(parsed.query),
    ]

# =========================
# 🤖 TRAINING
# =========================

def train_ml_model():
    data = TrainingData.query.all()
    if len(data) < 5:
        return None, None

    texts = [d.feature_string for d in data]
    labels = [1 if d.label else 0 for d in data]

    X = vectorizer.fit_transform(texts)
    model = ml_model.fit(X, labels)

    return model, vectorizer

def train_dl_model():
    data = TrainingData.query.all()
    if len(data) < 10:
        return None

    X = []
    y = []

    for d in data:
        X.append(extract_advanced_features(d.feature_string))
        y.append(1 if d.label else 0)

    X = np.array(X)
    y = np.array(y)

    dl_model.fit(X, y)
    return dl_model

def init_models():
    global ml_model_trained, vectorizer_trained, dl_model_trained

    ml_model_trained, vectorizer_trained = train_ml_model()
    dl_model_trained = train_dl_model()

# =========================
# 🔎 NLP
# =========================

def nlp_analysis(url):
    score = 0
    words = ["login", "verify", "secure", "account", "update", "bank"]

    for w in words:
        if w in url.lower():
            score += 10

    if url.count('.') > 4:
        score += 15

    if "secure-" in url or "account-" in url:
        score += 15

    if re.search(r'[0-9]', url):
        score += 10

    return score

# =========================
# 🧠 LEARNING
# =========================

def apply_learning(value, score):
    data = TrainingData.query.filter_by(feature_string=value).all()
    if len(data) >= 3:
        score += 20
    return score

# =========================
# 🔥 ANALYSIS
# =========================

def analyze_url(url):
    score = 0

    # Blacklist
    if Blacklist.query.filter_by(target=url).first():
        return 95, True, "Blacklisted 🚫"

    # Rules
    if len(url) > 75:
        score += 10

    if not url.startswith("https"):
        score += 10

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 20

    if url.count('-') > 3 or '@' in url:
        score += 10

    # NLP
    score += nlp_analysis(url)

    # ML
    if ml_model_trained and vectorizer_trained:
        X_test = vectorizer_trained.transform([url])
        if ml_model_trained.predict(X_test)[0] == 1:
            score += 30

    # DL
    if dl_model_trained:
        features = np.array([extract_advanced_features(url)])
        if dl_model_trained.predict(features)[0] == 1:
            score += 40

    # Learning
    score = apply_learning(url, score)

    is_m = score > 50
    threat = "Phishing / مشبوه" if is_m else "Clean / آمن"

    return score, is_m, threat

def analyze_file(file):
    content = file.read()
    file.seek(0)

    file_hash = hashlib.md5(content).hexdigest()
    score = 0

    if Blacklist.query.filter_by(target=file_hash).first():
        return 99, True, "Known Malware ☠️", file_hash

    dangerous_ext = ['.exe', '.bat', '.cmd', '.js', '.vbs', '.ps1']
    if any(file.filename.lower().endswith(ext) for ext in dangerous_ext):
        score += 40

    if len(content) > 5 * 1024 * 1024:
        score += 10

    if b"cmd.exe" in content or b"powershell" in content:
        score += 30

    # entropy
    if len(content) > 0:
        entropy = len(set(content)) / len(content)
        if entropy > 0.9:
            score += 15

    score = apply_learning(file.filename, score)

    is_m = score > 50
    threat = "Malware / فيروس" if is_m else "Safe / سليم"

    return score, is_m, threat, file_hash

# =========================
# 🔐 AUTH
# =========================

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

ADMIN_USER = "admin"
ADMIN_PASS = hash_password("cyber2026")

# =========================
# 🌐 ROUTES (بدون تغيير)
# =========================

@app.route('/')
def index():
    total = ScanReport.query.count()
    threats = ScanReport.query.filter_by(is_malicious=True).count()
    stats = {'total_scans': total, 'threats': threats, 'clean': max(0, total - threats)}
    recent = ScanReport.query.order_by(ScanReport.id.desc()).limit(5).all()
    return render_template('index.html', stats=stats, recent_scans=recent)

@app.route('/threat_map')
def threat_map():
    return render_template('threat_map.html')

@app.route('/scan_url', methods=['GET', 'POST'])
def scan_url():
    result = None
    if request.method == 'POST':
        url = request.form.get('url')
        if url:
            score, is_m, threat = analyze_url(url)

            new_scan = ScanReport(
                target=url,
                type="رابط",
                is_malicious=is_m,
                threat_type=threat,
                score=score,
                timestamp=datetime.now().strftime('%H:%M')
            )
            db.session.add(new_scan)
            db.session.commit()
            result = new_scan

    return render_template('scan_url.html', result=result)

@app.route('/scan_file', methods=['GET', 'POST'])
def scan_file():
    file_data = None
    if request.method == 'POST':
        file = request.files.get('file')
        if file:
            score, is_m, threat, f_hash = analyze_file(file)

            new_scan = ScanReport(
                target=file.filename,
                type="ملف",
                is_malicious=is_m,
                threat_type=threat,
                score=score,
                timestamp=datetime.now().strftime('%H:%M'),
                md5_hash=f_hash
            )
            db.session.add(new_scan)
            db.session.commit()
            file_data = new_scan

    return render_template('scan_file.html', file_data=file_data)

@app.route('/dashboard')
def dashboard():
    all_scans = ScanReport.query.order_by(ScanReport.id.desc()).limit(10).all()
    total = ScanReport.query.count()
    malicious = ScanReport.query.filter_by(is_malicious=True).count()
    safe = max(0, total - malicious)

    stats = {'total': total, 'malicious': malicious, 'safe': safe}

    last_7 = ScanReport.query.order_by(ScanReport.id.desc()).limit(7).all()

    chart_data = {
        'labels': [s.timestamp for s in reversed(last_7)] if last_7 else ["بدء"],
        'data_points': [s.score for s in reversed(last_7)] if last_7 else [0],
        'pie_data': [malicious, safe]
    }

    threat_types = {}
    for r in ScanReport.query.all():
        t = r.threat_type
        threat_types[t] = threat_types.get(t, 0) + 1

    top_threat = max(threat_types, key=threat_types.get) if threat_types else "None"
    risk_percent = int((malicious / total) * 100) if total > 0 else 0

    return render_template('dashboard.html',
        stats=stats,
        all_scans=all_scans,
        chart_data=chart_data,
        top_threat=top_threat,
        risk_percent=risk_percent
    )

@app.route('/reports')
def reports():
    all_reports = ScanReport.query.order_by(ScanReport.id.desc()).all()
    return render_template('reports.html', all_reports=all_reports)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = hash_password(request.form.get('password'))

        if username == ADMIN_USER and password == ADMIN_PASS:
            session['logged_in'] = True
            return redirect(url_for('admin_panel'))

        flash("خطأ في البيانات")
    return render_template('login.html')

@app.route('/admin_panel')
def admin_panel():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    training_data = TrainingData.query.all()
    all_terms = Term.query.all()
    blacklist = Blacklist.query.all()

    return render_template('admin_panel.html',
        training_data=training_data,
        all_terms=all_terms,
        blacklist=blacklist
    )

@app.route('/admin/add_term', methods=['POST'])
def add_term():
    title = request.form.get('title')
    desc = request.form.get('description')
    if title and desc:
        db.session.add(Term(title=title, description=desc))
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/admin/delete_term/<int:id>')
def delete_term(id):
    term = db.session.get(Term, id)
    if term:
        db.session.delete(term)
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/admin/add_blacklist', methods=['POST'])
def add_blacklist():
    target = request.form.get('target')
    t_type = request.form.get('type')
    if target:
        db.session.add(Blacklist(target=target, type=t_type))
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/admin/delete_blacklist/<int:id>')
def delete_blacklist(id):
    item = db.session.get(Blacklist, id)
    if item:
        db.session.delete(item)
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/submit_feedback/<int:report_id>/<feedback>')
def submit_feedback(report_id, feedback):
    report = db.session.get(ScanReport, report_id)
    if report:
        db.session.add(TrainingData(
            feature_string=report.target,
            label=report.is_malicious
        ))
        db.session.commit()
        flash("تم استلام بلاغك")
    return redirect(request.referrer)

@app.route('/admin/confirm_feedback/<int:data_id>/<action>')
def confirm_feedback(data_id, action):
    data = db.session.get(TrainingData, data_id)
    if data:
        db.session.delete(data)
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/encyclopedia')
def encyclopedia():
    terms = Term.query.all()
    return render_template('encyclopedia.html', terms=terms)

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# =========================
# 🚀 RUN
# =========================

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        init_models()  # 🔥 تحسين الأداء
    app.run(debug=True)