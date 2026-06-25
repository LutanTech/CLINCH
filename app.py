import os
import secrets
import platform
import subprocess
import hashlib
from datetime import datetime
from flask import Flask, render_template, request, session, redirect, url_for, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, emit, join_room, leave_room

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(16)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///chat.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
socketio = SocketIO(app, cors_allowed_origins="*")

class User(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    username = db.Column(db.String(50), nullable=False)
    avatar_color = db.Column(db.String(7), nullable=False)
    mac_address = db.Column(db.String(17), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class ChatRoom(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    messages = db.relationship('Message', backref='room', lazy=True, cascade="all, delete-orphan")

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    msg_id = db.Column(db.String(36), nullable=False)
    room_id = db.Column(db.String(36), db.ForeignKey('chat_room.id'), nullable=False)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)
    username = db.Column(db.String(50), nullable=False)
    text = db.Column(db.Text, nullable=True)
    image = db.Column(db.Text, nullable=True)
    view_once = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class ActiveParticipant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)
    room_id = db.Column(db.String(36), db.ForeignKey('chat_room.id'), nullable=False)
    sid = db.Column(db.String(50), nullable=True)

class WhitelistedMAC(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    mac_address = db.Column(db.String(17), unique=True, nullable=False)

with app.app_context():
    db.create_all()
    if not WhitelistedMAC.query.filter_by(mac_address='00:00:00:00:00:00').first():
        db.session.add(WhitelistedMAC(mac_address='00:00:00:00:00:00'))
    if not WhitelistedMAC.query.filter_by(mac_address='FF:FF:FF:FF:FF:FF').first():
        db.session.add(WhitelistedMAC(mac_address='FF:FF:FF:FF:FF:FF'))
    db.session.commit()

ADJECTIVES = ["Swift", "Silent", "Neon", "Crypto", "Vortex", "Shadow", "Quantum", "Cosmic", "Prism", "Solar"]
NOUNS = ["Runner", "Ghost", "Matrix", "Hacker", "Falcon", "Pulse", "Cyborg", "Spectre", "Nova", "Titan"]
COLORS = ["#6366F1", "#10B981", "#8B5CF6", "#F59E0B", "#3B82F6", "#EC4899", "#22C55E", "#D946EF"]

def generate_profile():
    name = f"{secrets.choice(ADJECTIVES)}{secrets.choice(NOUNS)}{secrets.randbelow(900) + 100}"
    color = secrets.choice(COLORS)
    return name, color

def get_client_ip():
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    if ip and ',' in ip:
        ip = ip.split(',')[0].strip()
    return ip

def get_client_mac():
    ip = get_client_ip()
    if ip in ['127.0.0.1', '::1']:
        return '00:00:00:00:00:00'
    try:
        if platform.system().lower() == "windows":
            out = subprocess.check_output(["arp", "-a", ip]).decode("utf-8")
            for line in out.splitlines():
                if ip in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        return parts[1].replace("-", ":").upper()
        else:
            with open("/proc/net/arp", "r") as f:
                for line in f.readlines():
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            return parts[3].upper()
    except:
        pass
    h = hashlib.md5(ip.encode()).hexdigest()
    return ":".join([h[i:i+2] for i in range(0, 12, 2)]).upper()

def enforce_mac_whitelist():
    mac = get_client_mac()
    allowed = WhitelistedMAC.query.filter_by(mac_address=mac).first()
    if not allowed:
        abort(403)

@app.route('/')
def index():
    return render_template('chat.html', current_room=None)

@app.route('/chat/<room_id>')
def chat(room_id):
    room = ChatRoom.query.get(room_id)
    if not room:
        room = ChatRoom(id=room_id)
        db.session.add(room)
        db.session.commit()
    return render_template('chat.html', current_room=room_id)

@app.route('/admin')
def admin_panel():
    enforce_mac_whitelist()
    macs = WhitelistedMAC.query.all()
    rooms = ChatRoom.query.all()
    users = User.query.all()
    return render_template('admin.html', macs=macs, rooms=rooms, users=users, current_mac=get_client_mac())

@app.route('/admin/whitelist/add', methods=['POST'])
def add_whitelist_mac():
    enforce_mac_whitelist()
    mac = request.form.get('mac_address', '').strip().upper()
    if mac:
        existing = WhitelistedMAC.query.filter_by(mac_address=mac).first()
        if not existing:
            db.session.add(WhitelistedMAC(mac_address=mac))
            db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/admin/whitelist/delete/<int:mac_id>', methods=['POST'])
def delete_whitelist_mac(mac_id):
    enforce_mac_whitelist()
    mac_to_delete = WhitelistedMAC.query.get_or_404(mac_id)
    if mac_to_delete.mac_address not in ['00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF']:
        db.session.delete(mac_to_delete)
        db.session.commit()
    return redirect(url_for('admin_panel'))

@app.route('/api/init_session', methods=['POST'])
def init_session():
    data = request.json or {}
    uid = data.get('user_id')
    user = None
    client_mac = get_client_mac()
    if uid:
        user = User.query.get(uid)
    if not user:
        uid = secrets.token_hex(16)
        name, color = generate_profile()
        user = User(id=uid, username=name, avatar_color=color, mac_address=client_mac)
        db.session.add(user)
        db.session.commit()
    else:
        user.mac_address = client_mac
        db.session.commit()
    return jsonify({
        'id': user.id,
        'username': user.username,
        'avatar_color': user.avatar_color
    })

@app.route('/api/user_rooms/<user_id>')
def get_user_rooms(user_id):
    rooms = db.session.query(ChatRoom).join(ActiveParticipant).filter(ActiveParticipant.user_id == user_id).all()
    return jsonify([{
        'id': r.id
    } for r in rooms])

@app.route('/api/room_messages/<room_id>')
def get_room_messages(room_id):
    room = ChatRoom.query.get(room_id)
    if not room:
        return jsonify([])
    messages = Message.query.filter_by(room_id=room_id).order_by(Message.created_at.asc()).all()
    result = []
    for m in messages:
        user = User.query.get(m.user_id)
        color = user.avatar_color if user else "#6366F1"
        result.append({
            'msg_id': m.msg_id,
            'user_id': m.user_id,
            'username': m.username,
            'color': color,
            'text': m.text,
            'image': m.image,
            'view_once': m.view_once
        })
    return jsonify(result)

@app.route('/api/register_participant', methods=['POST'])
def register_participant():
    data = request.json or {}
    uid = data.get('user_id')
    room_id = data.get('room_id')
    if uid and room_id:
        user = User.query.get(uid)
        room = ChatRoom.query.get(room_id)
        if user and room:
            participant = ActiveParticipant.query.filter_by(user_id=uid, room_id=room_id).first()
            if not participant:
                participant = ActiveParticipant(user_id=uid, room_id=room_id)
                db.session.add(participant)
                db.session.commit()
            return jsonify({'status': 'ok'})
    return jsonify({'status': 'error'}), 400

@socketio.on('connect')
def handle_connect():
    uid = request.args.get('user_id')
    if uid:
        participants = ActiveParticipant.query.filter_by(user_id=uid).all()
        for p in participants:
            p.sid = request.sid
            db.session.commit()
            join_room(p.room_id)

@socketio.on('disconnect')
def handle_disconnect():
    sid = request.sid
    participants = ActiveParticipant.query.filter_by(sid=sid).all()
    for p in participants:
        leave_room(p.room_id)
        p.sid = None
        db.session.commit()

@socketio.on('join_chat_room')
def on_join(data):
    room = data.get('room_id')
    uid = data.get('user_id')
    if room and uid:
        join_room(room)
        p = ActiveParticipant.query.filter_by(user_id=uid, room_id=room).first()
        if p:
            p.sid = request.sid
            db.session.commit()

@socketio.on('send_msg')
def handle_msg(data):
    room = data.get('room_id')
    uid = data.get('user_id')
    user = User.query.get(uid)
    if room and user:
        msg_id = data.get('msg_id') or secrets.token_hex(8)
        db_msg = Message(
            msg_id=msg_id,
            room_id=room,
            user_id=user.id,
            username=user.username,
            text=data.get('text', ''),
            image=data.get('image', None),
            view_once=data.get('view_once', False)
        )
        db.session.add(db_msg)
        db.session.commit()
        payload = {
            'msg_id': msg_id,
            'user_id': user.id,
            'username': user.username,
            'color': user.avatar_color,
            'text': data.get('text', ''),
            'image': data.get('image', None),
            'view_once': data.get('view_once', False)
        }
        emit('receive_msg', payload, to=room)

@socketio.on('msg_delivered')
def handle_delivery(data):
    room = data.get('room_id')
    msg_id = data.get('msg_id')
    user_id = data.get('user_id')
    if room and msg_id:
        emit('msg_delivered_update', {
            'msg_id': msg_id,
            'user_id': user_id
        }, to=room, include_self=False)

@socketio.on('typing_status')
def handle_typing(data):
    room = data.get('room_id')
    uid = data.get('user_id')
    user = User.query.get(uid)
    if room and user:
        emit('typing_update', {
            'user_id': user.id,
            'username': user.username,
            'is_typing': data.get('is_typing', False)
        }, to=room, include_self=False)

if __name__ == '__main__':
    socketio.run(app, debug=True)