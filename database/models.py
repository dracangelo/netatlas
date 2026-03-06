from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(15), nullable=False)
    mac = db.Column(db.String(17), nullable=False, unique=True)
    hostname = db.Column(db.String(255), default="Unknown")
    custom_name = db.Column(db.String(255))
    vendor = db.Column(db.String(255), default="Unknown")
    device_type = db.Column(db.String(50), default="Unknown")
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    status = db.Column(db.String(10), default='online')
    risk_score = db.Column(db.Integer, default=0)
    is_known = db.Column(db.Boolean, default=False)
    ignore = db.Column(db.Boolean, default=False)
    notes = db.Column(db.Text)

class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    subnet = db.Column(db.String(20))
    duration = db.Column(db.Float)
    device_count = db.Column(db.Integer)

class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    type = db.Column(db.String(50))
    message = db.Column(db.Text)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    severity = db.Column(db.String(10), default='low')  # low, medium, high

class DeviceHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip = db.Column(db.String(15))
    mac = db.Column(db.String(17))
    hostname = db.Column(db.String(255))
    status = db.Column(db.String(10))
