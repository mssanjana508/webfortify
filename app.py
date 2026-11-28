"""
FILE 1 OF 6: app.py
Secure Web Application - Main Flask Application
"""
import os
import sys
import logging
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, send_from_directory, jsonify, abort
)

from security_utils import (
    init_db, register_user, authenticate_user,
    get_all_users_safe, log_security_event,
    save_uploaded_file, get_safe_file_content,
    list_uploaded_files, check_path_traversal_defense,
    process_temporary_data_securely, UPLOAD_DIR,
    PREDEFINED_COMMANDS, execute_safe_command,
    check_command_injection_defense,
    get_installed_packages, get_pinned_requirements,
    run_pip_audit_scan
)

LOG_FILE_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), 'app.log'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] [%(name)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE_PATH, encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("secure_web_app")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(32).hex())

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    UPLOAD_FOLDER=UPLOAD_DIR
)

@app.after_request
def apply_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response

# Error Handlers (Fix for Vulnerability 4: Specific exception handling + zero leakage)
@app.errorhandler(400)
def handle_bad_request(e):
    logger.warning("HTTP 400 from %s: %s", request.remote_addr, str(e))
    return render_template('index.html', page='error', error_code="400",
                           error_title="400 Bad Request",
                           error_description="The server could not understand your request due to invalid parameters."), 400

@app.errorhandler(403)
def handle_forbidden(e):
    logger.warning("HTTP 403 from %s on %s", request.remote_addr, request.path)
    return render_template('index.html', page='error', error_code="403",
                           error_title="403 Forbidden",
                           error_description="You do not have permission to access the requested resource."), 403

@app.errorhandler(404)
def handle_not_found(e):
    return render_template('index.html', page='error', error_code="404",
                           error_title="404 Page Not Found",
                           error_description="The resource you requested does not exist."), 404

@app.errorhandler(500)
def handle_server_error(e):
    logger.error("HTTP 500 on %s: %s", request.path, str(e), exc_info=True)
    return render_template('index.html', page='error', error_code="500",
                           error_title="500 Internal Server Error",
                           error_description="An internal error occurred. Technical details have been logged to app.log for administrator review."), 500

# Application Routes
@app.route('/')
def home():
    return render_template('index.html', page='home', now=datetime.now(timezone.utc))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template('index.html', page='register', username=username)

        success, message = register_user(username, password)
        if success:
            log_security_event("REGISTRATION", username, request.remote_addr, "Account created", "SUCCESS")
            flash(message, "success")
            return redirect(url_for('login'))
        else:
            flash(message, "danger")
            return render_template('index.html', page='register', username=username)

    return render_template('index.html', page='register')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        success, message, user_data = authenticate_user(username, password)
        if success:
            session['user_id'] = user_data['id']
            session['username'] = user_data['username']
            session['role'] = user_data['role']
            log_security_event("LOGIN", username, request.remote_addr, "Authenticated", "SUCCESS")
            flash(f"Welcome back, {user_data['username']}!", "success")
            return redirect(url_for('home'))
        else:
            flash(message, "danger")
            return render_template('index.html', page='login', username=username)

    return render_template('index.html', page='login')

@app.route('/logout')
def logout():
    session.clear()
    flash("You have been securely logged out.", "info")
    return redirect(url_for('login'))

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash("No file part provided.", "warning")
            return redirect(request.url)

        file = request.files['file']
        success, message, meta = save_uploaded_file(file)
        if success:
            flash(f"{message} Stored safely as: {meta['stored_name']}", "success")
        else:
            flash(message, "danger")
        return redirect(url_for('upload'))

    files = list_uploaded_files()
    return render_template('index.html', page='upload', files=files)

@app.route('/view-file/<path:filename>')
def view_file_content(filename):
    success, message, content = get_safe_file_content(filename)
    if not success:
        flash(message, "danger")
        return redirect(url_for('upload'))
    return render_template('index.html', page='upload', files=list_uploaded_files(),
                           viewing_filename=filename, file_content=content)

@app.route('/download/<path:filename>')
def download_file(filename):
    if '..' in filename or '/' in filename or '\\' in filename:
        abort(403)
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)

@app.route('/command', methods=['GET', 'POST'])
def command_utility():
    result_output = None
    selected_cmd = "ping_local"
    target_ip = "127.0.0.1"

    if request.method == 'POST':
        selected_cmd = request.form.get('command_key', 'ping_local')
        target_ip = request.form.get('target_ip', '127.0.0.1').strip()
        success, output = execute_safe_command(selected_cmd, target_ip)
        result_output = {"success": success, "command": selected_cmd, "target": target_ip, "output": output}
        if not success:
            flash(output, "danger")

    return render_template('index.html', page='command', commands=PREDEFINED_COMMANDS,
                           result=result_output, selected_cmd=selected_cmd, target_ip=target_ip)

@app.route('/security-analysis')
def security_analysis():
    return render_template('index.html', page='security-analysis')

@app.route('/recommendations')
def recommendations():
    return render_template('index.html', page='recommendations')

@app.route('/dependencies')
def dependencies():
    return render_template('index.html', page='dependencies',
                           installed=get_installed_packages(),
                           pinned=get_pinned_requirements(),
                           audit=run_pip_audit_scan())

@app.route('/test-lab')
def test_lab():
    return render_template('index.html', page='test-lab', users_db=get_all_users_safe())

# Testing Lab AJAX Endpoints
@app.route('/api/test/command-injection', methods=['POST'])
def api_test_command_injection():
    data = request.get_json(silent=True) or request.form
    return jsonify(check_command_injection_defense(data.get('test_string', '')))

@app.route('/api/test/path-traversal', methods=['POST'])
def api_test_path_traversal():
    data = request.get_json(silent=True) or request.form
    return jsonify(check_path_traversal_defense(data.get('test_path', '')))

@app.route('/api/test/temp-file', methods=['POST'])
def api_test_temp_file():
    data = request.get_json(silent=True) or request.form
    success, msg, metrics = process_temporary_data_securely(data.get('payload', 'Confidential Data'))
    return jsonify({"success": success, "message": msg, "metrics": metrics})

@app.route('/api/trigger-error/<error_type>')
def api_trigger_error(error_type):
    if error_type in ["400", "403", "404"]:
        abort(int(error_type))
    elif error_type == "500":
        try:
            _ = 1 / 0
        except ZeroDivisionError as err:
            logger.error("Deliberately triggered 500 test: %s", str(err), exc_info=True)
            abort(500)
    abort(404)

if __name__ == '__main__':
    init_db()
    app.run(host='127.0.0.1', port=5000, debug=False)