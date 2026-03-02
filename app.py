import os
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_from_directory, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['SECRET_KEY'] = 'vaultflow_secure_key_2026'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vault.db'
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'Server_Side_Storage')
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0 # Disable caching for development
db = SQLAlchemy(app)

# Ensure the uploads folder exists
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

# User Table for Login/Register
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)

class Log(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.String(50), nullable=False)

with app.app_context():
    db.create_all()

def get_file_icon(filename):
    """Determines the Font Awesome icon class based on the file extension."""
    _, ext = os.path.splitext(filename)
    ext = ext.lower()
    icon_map = {
        'fa-file-image': ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.svg'],
        'fa-file-pdf':   ['.pdf'],
        'fa-file-word':  ['.doc', '.docx'],
        'fa-file-excel': ['.xls', '.xlsx'],
        'fa-file-archive': ['.zip', '.rar', '.tar', '.gz', '.7z'],
        'fa-file-code':  ['.py', '.js', '.html', '.css', '.json']
    }
    for icon_class, extensions in icon_map.items():
        if ext in extensions:
            return icon_class
    return 'fa-file'

def get_file_category(filename):
    """Categorizes files for frontend display logic."""
    _, ext = os.path.splitext(filename)
    ext = ext.lower()
    if ext in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.svg']:
        return 'image'
    elif ext in ['.pdf']:
        return 'pdf'
    elif ext in ['.zip', '.rar', '.tar', '.gz', '.7z']:
        return 'archive'
    return 'other'

# --- ROUTES ---

@app.route('/favicon.ico')
def favicon():
    return '', 204

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard_view'))
    return render_template('login.html')

@app.route('/register', methods=['POST'])
def register_user():
    data = request.get_json(silent=True) or request.form

    if not data or 'email' not in data or 'password' not in data:
        return jsonify({"message": "Email and Password are required"}), 400

    if len(data['password']) < 8:
        return jsonify({"message": "Password must be at least 8 characters long"}), 400

    if User.query.filter_by(email=data['email']).first():
        return jsonify({"message": "User already exists"}), 400

    hashed_pw = generate_password_hash(data['password'], method='pbkdf2:sha256')
    new_user = User(email=data['email'], password=hashed_pw)
    db.session.add(new_user)
    db.session.commit()
    
    return jsonify({"message": "User created"}), 201

@app.route('/login', methods=['POST'])
def login_user():
    data = request.get_json(silent=True) or request.form
    if not data or 'email' not in data or 'password' not in data:
        return jsonify({"message": "Missing credentials"}), 400

    user = User.query.filter_by(email=data['email']).first()
    if user and check_password_hash(user.password, data['password']):
        session['user_id'] = user.id
        session['email'] = user.email
        return jsonify({"message": "Login successful"}), 200
    return jsonify({"message": "Invalid credentials"}), 401

@app.route('/dashboard')
def dashboard_view():
    if 'user_id' not in session:
        return redirect(url_for('index'))
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
    files = []
    if os.path.exists(user_folder):
        files = [{'name': f, 'icon': get_file_icon(f)} for f in os.listdir(user_folder)]
    return render_template('dashboard.html', files=files)

@app.route('/upload', methods=['POST'])
def upload_encrypted_file():
    try:
        if 'user_id' not in session:
            return jsonify({"message": "Unauthorized"}), 401
        if 'file' not in request.files:
            return jsonify({"message": "No file"}), 400
        file = request.files['file']
        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({"message": "Invalid filename"}), 400
        # Saves the file to user specific folder
        user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
        if not os.path.exists(user_folder):
            os.makedirs(user_folder)
        file.save(os.path.join(user_folder, filename))
        return jsonify({"message": "Upload successful"}), 200
    except Exception as e:
        print(f"Upload Failed: {e}")
        return jsonify({"message": str(e)}), 500

@app.route('/files')
def get_file_list():
    if 'user_id' not in session:
        return jsonify([])
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
    if not os.path.exists(user_folder):
        return jsonify([])
    files = os.listdir(user_folder)
    files_with_icons = []
    for f in files:
        cat = get_file_category(f)
        _, ext = os.path.splitext(f)
        files_with_icons.append({
            'name': f,
            'icon': get_file_icon(f),
            'category': cat,
            'is_image': (cat == 'image'),
            'file_type': ext.lstrip('.').lower() or 'file'
        })
    return jsonify(files_with_icons)

@app.route('/download/<filename>')
def download_encrypted_file(filename):
    if 'user_id' not in session:
        return redirect(url_for('index'))
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
    return send_from_directory(user_folder, filename, as_attachment=True, download_name=filename)

@app.route('/delete/<filename>', methods=['DELETE'])
def delete_vault_file(filename):
    if 'user_id' not in session:
        return jsonify({"message": "Unauthorized"}), 401
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], str(session['user_id']))
    file_path = os.path.join(user_folder, filename)
    if os.path.exists(file_path):
        os.remove(file_path)
        return jsonify({"message": "Deleted"}), 200
    return jsonify({"message": "File not found"}), 404

@app.route('/logout')
def logout_user():
    session.clear()
    return redirect(url_for('index'))

@app.route('/log', methods=['POST'])
def save_log():
    if 'user_id' not in session:
        return jsonify({"message": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    action = data.get('action')
    if action:
        new_log = Log(user_id=session['user_id'], action=action, timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        db.session.add(new_log)
        db.session.commit()
    return jsonify({"status": "success"}), 200

@app.route('/logs')
def get_logs():
    if 'user_id' not in session:
        return jsonify([])
    logs = Log.query.filter_by(user_id=session['user_id']).order_by(Log.id.desc()).all()
    return jsonify([{'action': l.action, 'timestamp': l.timestamp} for l in logs])

# --------------------------

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)
