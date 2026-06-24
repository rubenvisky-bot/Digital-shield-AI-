import os
import json
import time
import uuid
import hashlib
import jwt
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room, leave_room
import random
import re

# ------------------ CONFIG ------------------
SECRET_KEY = "digital-shield-super-secret-2026"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE = 15  # minutes
REFRESH_TOKEN_EXPIRE = 7   # days

app = Flask(__name__, static_folder='.')
app.config['SECRET_KEY'] = SECRET_KEY
CORS(app, resources={r"/*": {"origins": "*"}})
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# ------------------ IN-MEMORY STORE ------------------
users = {
    "admin@shield.com": {
        "password": hashlib.sha256("admin123".encode()).hexdigest(),
        "name": "Admin",
        "role": "admin",
        "mfa_enabled": False,
        "created_at": datetime.now().isoformat()
    }
}
refresh_tokens = {}
api_keys = {}
audit_logs = []
events = []
alerts = []
incidents = []
firewall_rules = [
    {"id": "fw1", "action": "allow", "src": "*", "dst": "*", "port": "*", "enabled": True}
]
ioc_db = {
    "ips": {"192.168.1.100": "malicious", "10.0.0.1": "suspicious"},
    "domains": {"evil.com": "malware", "phish.net": "phishing"},
    "hashes": {"d41d8cd98f00b204e9800998ecf8427e": "known_malware"}
}
endpoint_agents = {}
active_sessions = {}

# ------------------ HELPERS ------------------
def generate_id():
    return str(uuid.uuid4())[:8]

def hash_password(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def verify_password(pw, hashed):
    return hash_password(pw) == hashed

def create_token(user, token_type='access'):
    exp = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE if token_type=='access' else REFRESH_TOKEN_EXPIRE*1440)
    payload = {'sub': user, 'exp': exp, 'type': token_type}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        return None

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get('Authorization')
        if not auth or not auth.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid token'}), 401
        token = auth.split(' ')[1]
        payload = decode_token(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401
        request.user = payload['sub']
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = request.user
        if user not in users or users[user].get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated

# ------------------ AUTH ENDPOINTS ------------------
@app.route('/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    if email not in users:
        users[email] = {
            'password': hash_password(password),
            'name': email.split('@')[0],
            'role': 'user',
            'mfa_enabled': False,
            'created_at': datetime.now().isoformat()
        }
    else:
        if not verify_password(password, users[email]['password']):
            return jsonify({'error': 'Invalid credentials'}), 401
    access_token = create_token(email, 'access')
    refresh_token = create_token(email, 'refresh')
    refresh_tokens[email] = refresh_token
    audit_logs.append({'user': email, 'action': 'login', 'timestamp': datetime.now().isoformat()})
    return jsonify({
        'access_token': access_token,
        'refresh_token': refresh_token,
        'user': {'email': email, 'name': users[email]['name'], 'role': users[email]['role']}
    })

@app.route('/auth/refresh', methods=['POST'])
def refresh():
    data = request.get_json()
    token = data.get('refresh_token')
    payload = decode_token(token)
    if not payload or payload['type'] != 'refresh':
        return jsonify({'error': 'Invalid refresh token'}), 401
    user = payload['sub']
    if refresh_tokens.get(user) != token:
        return jsonify({'error': 'Token mismatch'}), 401
    new_access = create_token(user, 'access')
    return jsonify({'access_token': new_access})

@app.route('/auth/logout', methods=['POST'])
@token_required
def logout():
    user = request.user
    if user in refresh_tokens:
        del refresh_tokens[user]
    audit_logs.append({'user': user, 'action': 'logout', 'timestamp': datetime.now().isoformat()})
    return jsonify({'message': 'Logged out'})

@app.route('/auth/me', methods=['GET'])
@token_required
def me():
    user = request.user
    return jsonify({'email': user, 'name': users[user]['name'], 'role': users[user]['role']})

# ------------------ ADMIN: USER MANAGEMENT ------------------
@app.route('/admin/users', methods=['GET'])
@token_required
@admin_required
def list_users():
    return jsonify([{'email': k, **v} for k,v in users.items()])

@app.route('/admin/users/<email>', methods=['DELETE'])
@token_required
@admin_required
def delete_user(email):
    if email in users:
        del users[email]
        return jsonify({'message': 'User deleted'})
    return jsonify({'error': 'User not found'}), 404

# ------------------ REAL-TIME INGESTION (REST + WebSocket) ------------------
@app.route('/ingest/log', methods=['POST'])
@token_required
def ingest_log():
    data = request.get_json()
    event = {
        'id': generate_id(),
        'type': 'log',
        'source': data.get('source', 'unknown'),
        'message': data.get('message', ''),
        'severity': data.get('severity', 'info'),
        'timestamp': datetime.now().isoformat(),
        'user': request.user
    }
    events.append(event)
    detect_threats(event)
    socketio.emit('new_event', event, room='live')
    return jsonify({'status': 'ingested', 'id': event['id']})

@socketio.on('connect')
def handle_connect():
    join_room('live')

@socketio.on('disconnect')
def handle_disconnect():
    pass

# ------------------ DETECTION ENGINE ------------------
def detect_threats(event):
    severity = event.get('severity', 'info')
    msg = event.get('message', '').lower()
    if severity == 'critical' or 'bruteforce' in msg or 'attack' in msg:
        alert = {
            'id': generate_id(),
            'type': 'security_alert',
            'severity': 'high' if 'bruteforce' in msg else 'medium',
            'description': f"Potential threat detected: {msg[:50]}",
            'timestamp': datetime.now().isoformat(),
            'source': event.get('source', 'unknown'),
            'mitre_id': 'T1110' if 'bruteforce' in msg else None
        }
        alerts.append(alert)
        socketio.emit('new_alert', alert, room='live')
        if alert['severity'] == 'high':
            incident = {
                'id': generate_id(),
                'title': f"Incident: {alert['description']}",
                'status': 'open',
                'severity': 'critical',
                'created_at': datetime.now().isoformat(),
                'alerts': [alert['id']]
            }
            incidents.append(incident)
            socketio.emit('new_incident', incident, room='live')

# ------------------ THREAT INTELLIGENCE ------------------
@app.route('/ti/reputation/ip/<ip>', methods=['GET'])
@token_required
def ip_reputation(ip):
    rep = ioc_db['ips'].get(ip, 'unknown')
    return jsonify({'ip': ip, 'reputation': rep})

@app.route('/ti/reputation/domain/<domain>', methods=['GET'])
@token_required
def domain_reputation(domain):
    rep = ioc_db['domains'].get(domain, 'unknown')
    return jsonify({'domain': domain, 'reputation': rep})

@app.route('/ti/ioc/search', methods=['GET'])
@token_required
def search_ioc():
    q = request.args.get('q', '')
    results = []
    for key, val in ioc_db['ips'].items():
        if q in key:
            results.append({'type': 'ip', 'value': key, 'reputation': val})
    for key, val in ioc_db['domains'].items():
        if q in key:
            results.append({'type': 'domain', 'value': key, 'reputation': val})
    return jsonify(results)

# ------------------ SOC DASHBOARD DATA ------------------
@app.route('/soc/stats', methods=['GET'])
@token_required
def soc_stats():
    return jsonify({
        'total_events': len(events),
        'total_alerts': len(alerts),
        'total_incidents': len(incidents),
        'recent_alerts': alerts[-10:],
        'recent_incidents': incidents[-5:],
        'threat_level': min(100, len(alerts) * 5),
        'top_sources': [
            {'source': '192.168.1.1', 'count': 12},
            {'source': '10.0.0.2', 'count': 8}
        ]
    })

# ------------------ INCIDENT RESPONSE ------------------
@app.route('/incidents', methods=['GET'])
@token_required
def list_incidents():
    return jsonify(incidents)

@app.route('/incidents/<incident_id>/respond', methods=['POST'])
@token_required
def respond_incident(incident_id):
    data = request.get_json()
    action = data.get('action')
    for inc in incidents:
        if inc['id'] == incident_id:
            if action == 'block_ip':
                ip = data.get('ip')
                if ip:
                    firewall_rules.append({
                        'id': generate_id(),
                        'action': 'block',
                        'src': ip,
                        'dst': '*',
                        'port': '*',
                        'enabled': True,
                        'reason': f"Blocked by incident response for {incident_id}"
                    })
                    inc['status'] = 'contained'
                    return jsonify({'message': f"IP {ip} blocked"})
            elif action == 'quarantine':
                inc['status'] = 'quarantined'
                return jsonify({'message': 'Device quarantined'})
            inc['status'] = 'closed'
            return jsonify({'message': 'Incident updated'})
    return jsonify({'error': 'Incident not found'}), 404

# ------------------ FIREWALL MANAGEMENT ------------------
@app.route('/firewall/rules', methods=['GET'])
@token_required
def get_rules():
    return jsonify(firewall_rules)

@app.route('/firewall/rules', methods=['POST'])
@token_required
@admin_required
def add_rule():
    data = request.get_json()
    rule = {
        'id': generate_id(),
        'action': data.get('action', 'allow'),
        'src': data.get('src', '*'),
        'dst': data.get('dst', '*'),
        'port': data.get('port', '*'),
        'enabled': True
    }
    firewall_rules.append(rule)
    return jsonify(rule)

# ------------------ ENDPOINT AGENT SIMULATION ------------------
@app.route('/endpoint/register', methods=['POST'])
def register_agent():
    data = request.get_json()
    agent_id = data.get('agent_id', generate_id())
    endpoint_agents[agent_id] = {
        'status': 'online',
        'last_seen': datetime.now().isoformat(),
        'hostname': data.get('hostname', 'unknown'),
        'ip': data.get('ip', 'unknown')
    }
    return jsonify({'agent_id': agent_id, 'status': 'registered'})

@app.route('/endpoint/agents', methods=['GET'])
@token_required
def list_agents():
    return jsonify(endpoint_agents)

# ------------------ AI ASSISTANT (mock) ------------------
@app.route('/ai/query', methods=['POST'])
@token_required
def ai_query():
    data = request.get_json()
    query = data.get('query', '')
    return jsonify({
        'answer': f"I analyzed your query: '{query}'. No critical threats detected at this moment.",
        'confidence': 0.92
    })

# ------------------ ANALYTICS / KPIs ------------------
@app.route('/analytics/kpis', methods=['GET'])
@token_required
def analytics_kpis():
    return jsonify({
        'detection_rate': 98.5,
        'mean_time_to_detect': 4.2,
        'mean_time_to_respond': 12.8,
        'risk_score': 35,
        'forecast': [22, 24, 27, 30, 28]
    })

# ------------------ NOTIFICATIONS (mock) ------------------
@app.route('/notify/test', methods=['POST'])
@token_required
def test_notification():
    return jsonify({'message': 'Notification sent (mock)'})

# ------------------ AUDIT LOG ------------------
@app.route('/audit', methods=['GET'])
@token_required
@admin_required
def get_audit():
    return jsonify(audit_logs[-50:])

# ------------------ SERVE FRONTEND ------------------
@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

# ------------------ RUN ------------------
if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)
