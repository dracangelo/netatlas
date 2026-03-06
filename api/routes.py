"""
NetAtlas - Network Scanner API Routes
====================================
This module contains the main Flask application routes for the NetAtlas network scanner.
It provides web interface and API endpoints for network device monitoring, scanning,
and security alert management.

Author: NetAtlas Development Team
Version: 1.0.0
"""

# Standard library imports for PDF generation, I/O operations, logging, and system utilities
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from io import BytesIO, StringIO
import logging
import os
import sys
import time

# Add parent directory to Python path for importing modules from other directories
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Flask framework imports for web application functionality
from flask import Flask, jsonify, request, redirect, url_for, flash
from flask import render_template
from flask_sqlalchemy import SQLAlchemy

# Date/time handling with timezone support
from datetime import datetime, timezone

# Threading support for background monitoring
from threading import Thread

# Custom module imports for network scanning and device information
from scanner.arp_scanner import scan_network, get_local_ip_and_subnet, get_gateway_info
from utils.mac_lookup import lookup_vendor
from database.models import db, Device, Scan, Alert, DeviceHistory

# Ensure logs directory exists for application logging
os.makedirs('logs', exist_ok=True)

# Configure logging to write to network_scan.log file with timestamp and log level
logging.basicConfig(filename='logs/network_scan.log', level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Initialize Flask application with custom template and static folders
app = Flask(__name__, template_folder='../web/templates', static_folder='../web/static')

# Database configuration - SQLite database in the database directory
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///../database/netatlas.db'

# Secret key for session management - should be changed in production
app.config['SECRET_KEY'] = 'net-dev-scan-secret-key-change-in-production'

# Initialize SQLAlchemy with the Flask app
db.init_app(app)

# Global flag to control background monitoring thread
monitoring_active = False

def monitoring_thread(app):
    """
    Background monitoring thread that continuously scans the network for devices.
    
    This function runs in a separate thread and periodically scans the network
    when monitoring is active. It updates device information in the database
    and maintains device status.
    
    Args:
        app: Flask application instance for database context
    """
    with app.app_context():
        while True:
            if monitoring_active:
                try:
                    # Get the local network subnet for scanning
                    subnet = get_local_ip_and_subnet()
                    
                    # Perform network scan to discover devices
                    devices_scanned = scan_network(subnet)
                    
                    # Process each discovered device
                    for dev in devices_scanned:
                        # Check if device already exists in database
                        device = Device.query.filter_by(mac=dev['mac']).first()
                        
                        if device:
                            # Update existing device information
                            device.last_seen = datetime.now(timezone.utc)
                            device.ip = dev['ip']
                            device.hostname = dev['hostname']
                            device.vendor = dev['vendor']
                            device.status = 'online'
                            device.risk_score = dev['risk_score']
                        else:
                            # Create new device record for newly discovered device
                            device = Device(
                                ip=dev['ip'], 
                                mac=dev['mac'], 
                                hostname=dev['hostname'], 
                                vendor=dev['vendor'], 
                                device_type=dev['device_type'], 
                                is_known=dev['is_known'], 
                                risk_score=dev['risk_score']
                            )
                            db.session.add(device)
                    
                    # Commit all changes to database
                    db.session.commit()
                    
                except Exception as e:
                    # Log any errors during monitoring but continue running
                    logging.error(f'Monitoring thread error: {e}')
                    pass
                
                # Wait 5 minutes before next scan when monitoring is active
                time.sleep(300)
            else:
                # Wait 1 second when monitoring is inactive
                time.sleep(1)

# Create database tables if they don't exist
with app.app_context():
    db.create_all()

# Start the background monitoring thread as a daemon thread
Thread(target=monitoring_thread, args=(app,), daemon=True).start()

@app.route('/')
def dashboard():
    """
    Main dashboard route that displays network overview.
    
    This endpoint provides a comprehensive view of the network including:
    - Total device count and statistics
    - Device type and vendor breakdowns
    - Recent alerts and activity
    - Charts and visualizations data
    
    Returns:
        Rendered HTML dashboard template with device data
    """
    # Get all devices from database
    devices = Device.query.all()
    
    # Calculate device statistics
    total_devices = Device.query.count()
    online_devices = Device.query.filter_by(status='online').count()
    unknown_devices = Device.query.filter_by(is_known=False).count()
    
    # Count devices by type and vendor for charts
    device_type_counts = {}
    vendor_counts = {}
    for device in devices:
        device_type_counts[device.device_type] = device_type_counts.get(device.device_type, 0) + 1
        vendor_counts[device.vendor] = vendor_counts.get(device.vendor, 0) + 1
    
    # Calculate online/offline counts
    online_count = online_devices
    offline_count = total_devices - online_devices
    
    # Get alert statistics and recent alerts
    alerts_count = Alert.query.count()
    alerts_list = Alert.query.order_by(Alert.timestamp.desc()).limit(5)
    
    # Get recent device activity history
    recent_activity = DeviceHistory.query.order_by(DeviceHistory.timestamp.desc()).limit(10).all()
    
    # Get most active devices based on history count
    most_active = db.session.query(
        Device.hostname, 
        db.func.count(DeviceHistory.id).label('activity_count')
    ).join(DeviceHistory).group_by(Device).order_by(db.desc('activity_count')).limit(5).all()
    
    # Render dashboard with all collected data
    return render_template(
        'dashboard.html', 
        devices=devices, 
        total_devices=total_devices, 
        online_devices=online_devices, 
        unknown_devices=unknown_devices, 
        device_type_counts=device_type_counts, 
        vendor_counts=vendor_counts, 
        online_count=online_count, 
        offline_count=offline_count, 
        alerts_count=alerts_count, 
        alerts_list=alerts_list, 
        recent_activity=recent_activity, 
        most_active=most_active
    )

@app.route('/scan')
def scan():
    """
    Network scan endpoint that performs a comprehensive network scan.
    
    This endpoint triggers an immediate network scan and:
    - Updates existing device information
    - Adds new devices to the database
    - Generates security alerts for suspicious activity
    - Detects potential ARP spoofing attacks
    - Identifies IP-MAC mismatches
    
    Returns:
        Redirect to dashboard after scan completion
    """
    try:
        # Get the local network subnet for scanning
        subnet = get_local_ip_and_subnet()
        
        # Perform the network scan
        devices_scanned = scan_network(subnet)
        
        # Log scan completion
        logging.info(f'Network scan completed, discovered {len(devices_scanned)} devices')
        
        # Track new devices for alert generation
        new_devices = []
        
        # Process each discovered device
        for dev in devices_scanned:
            # Check if device already exists in database
            device = Device.query.filter_by(mac=dev['mac']).first()
            
            if device:
                # Store old values for change detection
                old_ip = device.ip
                old_hostname = device.hostname
                
                # Check for reappearing suspicious devices (offline for >1 hour with high risk score)
                if (datetime.now(timezone.utc) - device.last_seen.replace(tzinfo=timezone.utc)).total_seconds() > 3600 and device.risk_score > 20:
                    alert = Alert(
                        type='Reappearing Suspicious Device', 
                        message=f'Suspicious device reappeared: {device.mac}', 
                        device_id=device.id, 
                        severity='high'
                    )
                    db.session.add(alert)
                    logging.warning(f'Alert: Reappearing Suspicious Device - Suspicious device reappeared: {device.mac}')
                
                # Update existing device information
                device.last_seen = datetime.now(timezone.utc)
                device.ip = dev['ip']
                device.hostname = dev['hostname']
                device.vendor = dev['vendor']
                device.status = 'online'
                device.risk_score = dev['risk_score']
                
                # Create history entry if IP or hostname changed
                if old_ip != device.ip or old_hostname != device.hostname:
                    history = DeviceHistory(
                        device_id=device.id, 
                        ip=device.ip, 
                        mac=device.mac, 
                        hostname=device.hostname, 
                        status=device.status
                    )
                    db.session.add(history)
            else:
                # Create new device record
                device = Device(
                    ip=dev['ip'], 
                    mac=dev['mac'], 
                    hostname=dev['hostname'], 
                    vendor=dev['vendor'], 
                    device_type=dev['device_type'], 
                    is_known=dev['is_known'], 
                    risk_score=dev['risk_score']
                )
                db.session.add(device)
                new_devices.append(device)
        
        # Commit all device changes to database
        db.session.commit()
        
        # Generate alerts for new devices
        for dev in new_devices:
            alert = Alert(
                type='New Device', 
                message=f'New device detected: {dev.mac}', 
                device_id=dev.id, 
                severity='low'
            )
            db.session.add(alert)
            logging.warning(f'Alert: New Device - New device detected: {dev.mac}')
            
            # Additional alert for unknown devices
            if not dev.is_known:
                alert = Alert(
                    type='Unknown Device', 
                    message=f'Unknown device detected: {dev.mac}', 
                    device_id=dev.id, 
                    severity='medium'
                )
                db.session.add(alert)
                logging.warning(f'Alert: Unknown Device - Unknown device detected: {dev.mac}')
        
        # Commit alert changes
        db.session.commit()
        
        # Security check: Detect potential ARP spoofing
        gateway_ip, gateway_mac = get_gateway_info()
        if gateway_ip and gateway_mac:
            for dev in devices_scanned:
                # Check if gateway IP has unexpected MAC address
                if dev['ip'] == gateway_ip and dev['mac'].upper() != gateway_mac.upper():
                    alert = Alert(
                        type='ARP Spoofing Detected', 
                        message=f'Possible ARP spoofing: Gateway {gateway_ip} has unexpected MAC {dev["mac"]}', 
                        device_id=None, 
                        severity='high'
                    )
                    db.session.add(alert)
                    logging.warning(f'Alert: ARP Spoofing Detected - Gateway {gateway_ip} has unexpected MAC {dev["mac"]}')
        
        # Security check: Detect IP-MAC mismatches (same IP with different MACs)
        ip_mac_map = {}
        for dev in devices_scanned:
            if dev['ip'] in ip_mac_map:
                # If same IP has different MAC, potential security issue
                if ip_mac_map[dev['ip']] != dev['mac']:
                    alert = Alert(
                        type='IP-MAC Mismatch', 
                        message=f'IP {dev["ip"]} associated with multiple MACs: {ip_mac_map[dev["ip"]]}, {dev["mac"]}', 
                        device_id=None, 
                        severity='medium'
                    )
                    db.session.add(alert)
                    logging.warning(f'Alert: IP-MAC Mismatch - IP {dev["ip"]} associated with multiple MACs: {ip_mac_map[dev["ip"]]}, {dev["mac"]}')
            else:
                ip_mac_map[dev['ip']] = dev['mac']
        
        # Commit all security alerts
        db.session.commit()

    except Exception as e:
        # Log any scan errors but don't crash the application
        logging.error(f'Scan failed: {e}')
        pass
    
    # Redirect back to dashboard after scan completion
    return redirect(url_for('dashboard'))

@app.route('/add_known/<mac>', methods=['POST'])
def add_known(mac):
    """
    Mark a device as known and trusted.
    
    This endpoint allows users to mark a device as known, which reduces
    its risk score and stops generating unknown device alerts.
    
    Args:
        mac: MAC address of the device to mark as known
    
    Returns:
        Redirect to dashboard with success message
    """
    # Find device by MAC address
    device = Device.query.filter_by(mac=mac).first()
    
    if device:
        # Mark device as known/trusted
        device.is_known = True
        db.session.commit()
        
        # Show success message to user
        flash(f'Device {mac} marked as known', 'success')
    
    return redirect(url_for('dashboard'))

@app.route('/remove_known/<mac>', methods=['POST'])
def remove_known(mac):
    """
    Mark a device as unknown/untrusted.
    
    This endpoint allows users to mark a device as unknown, which increases
    monitoring for that device and may generate alerts.
    
    Args:
        mac: MAC address of the device to mark as unknown
    
    Returns:
        Redirect to dashboard with success message
    """
    # Find device by MAC address
    device = Device.query.filter_by(mac=mac).first()
    
    if device:
        # Mark device as unknown/untrusted
        device.is_known = False
        db.session.commit()
        
        # Show success message to user
        flash(f'Device {mac} marked as unknown', 'success')
    
    return redirect(url_for('dashboard'))

@app.route('/start_monitoring')
def start_monitoring():
    """
    Start background network monitoring.
    
    This endpoint activates the background monitoring thread that
    continuously scans the network and updates device information.
    
    Returns:
        Redirect to dashboard with success message
    """
    # Set global monitoring flag to activate background thread
    global monitoring_active
    monitoring_active = True
    
    # Show success message to user
    flash('Network monitoring started successfully', 'success')
    return redirect(url_for('dashboard'))

@app.route('/device/<int:id>', methods=['GET', 'POST'])
def device_detail(id):
    """
    Device detail page with editing capabilities.
    
    This endpoint displays detailed information about a specific device
    and allows users to edit device properties like custom name, notes,
    and ignore status.
    
    Args:
        id: Database ID of the device
    
    Returns:
        Rendered HTML device detail page
    """
    # Get device from database or return 404 if not found
    device = Device.query.get_or_404(id)
    
    if request.method == 'POST':
        # Handle form submission for device updates
        device.custom_name = request.form.get('custom_name', '')
        device.notes = request.form.get('notes', '')
        device.ignore = 'ignore' in request.form
        db.session.commit()
        
        # Redirect to same page to show updated information
        return redirect(url_for('device_detail', id=id))
    
    # Get device history for display
    histories = DeviceHistory.query.filter_by(device_id=id).order_by(DeviceHistory.timestamp.desc()).all()
    
    # Render device detail page
    return render_template('device.html', device=device, histories=histories)

@app.route('/export/json')
def export_json():
    """
    Export all devices to JSON format.
    
    This endpoint provides a JSON export of all devices in the database
    with their complete information including IP, MAC, hostname, vendor,
    device type, risk score, and timestamps.
    
    Returns:
        JSON response with device data and download headers
    """
    # Convert all devices to JSON-serializable format
    devices_list = [
        {
            'ip': d.ip,
            'mac': d.mac,
            'hostname': d.hostname,
            'vendor': d.vendor,
            'device_type': d.device_type,
            'risk_score': d.risk_score,
            'is_known': d.is_known,
            'status': d.status,
            'first_seen': d.first_seen.isoformat() if d.first_seen else None,
            'last_seen': d.last_seen.isoformat() if d.last_seen else None
        } for d in Device.query.all()
    ]
    
    # Return JSON with download headers
    return {
        'devices': devices_list
    }, 200, {
        'Content-Type': 'application/json', 
        'Content-Disposition': 'attachment; filename=devices.json'
    }

@app.route('/export/alerts/json')
def export_alerts_json():
    """
    Export all alerts to JSON format.
    
    This endpoint provides a JSON export of all security alerts
    in the database with their timestamps, types, messages, and severity levels.
    
    Returns:
        JSON response with alert data and download headers
    """
    # Convert all alerts to JSON-serializable format
    alerts_list = [
        {
            'timestamp': a.timestamp.isoformat() if a.timestamp else None,
            'type': a.type,
            'message': a.message,
            'severity': a.severity
        } for a in Alert.query.all()
    ]
    
    # Return JSON with download headers
    return {
        'alerts': alerts_list
    }, 200, {
        'Content-Type': 'application/json', 
        'Content-Disposition': 'attachment; filename=alerts.json'
    }

@app.route('/export/pdf')
def export_pdf():
    """
    Export all devices to PDF format.
    
    This endpoint generates a PDF report containing all devices
    and their information using ReportLab library.
    
    Returns:
        PDF file with device data and download headers
    """
    # Create PDF buffer and canvas
    buffer = BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    
    # Add report title
    c.drawString(100, height - 100, "NetAtlas Device Report")
    y = height - 120
    
    # Get all devices from database
    devices = Device.query.all()
    
    # Add each device to PDF
    for device in devices:
        # Check if we need a new page
        if y < 100:
            c.showPage()
            y = height - 100
        
        # Add device information line
        c.drawString(100, y, f"IP: {device.ip}, MAC: {device.mac}, Hostname: {device.hostname}, Vendor: {device.vendor}, Type: {device.device_type}, Risk: {device.risk_score}")
        y -= 20
    
    # Save PDF and return
    c.save()
    buffer.seek(0)
    return buffer.read(), 200, {'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename=devices.pdf'}

@app.route('/export/csv')
def export_csv():
    """
    Export all devices to CSV format.
    
    This endpoint provides a CSV export of all devices in the database
    with their complete information in a tabular format.
    
    Returns:
        CSV file with device data and download headers
    """
    # Create string buffer for CSV output
    output = StringIO()
    writer = csv.writer(output)
    
    # Write CSV header row
    writer.writerow(['IP Address', 'MAC Address', 'Hostname', 'Vendor', 'Device Type', 'Risk Score', 'Status', 'First Seen', 'Last Seen'])
    
    # Get all devices from database
    devices = Device.query.all()
    
    # Write each device as a CSV row
    for device in devices:
        writer.writerow([
            device.ip, 
            device.mac, 
            device.hostname, 
            device.vendor, 
            device.device_type, 
            device.risk_score, 
            device.status, 
            device.first_seen, 
            device.last_seen
        ])
    
    # Reset buffer position and return CSV
    output.seek(0)
    return output.read(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename=devices.csv'}

@app.route('/settings')
def settings():
    """
    Settings page for application configuration.
    
    This endpoint displays the settings page where users can
    configure application preferences and monitoring options.
    
    Returns:
        Rendered HTML settings page
    """
    return render_template('settings.html')

@app.route('/api/devices')
def api_devices():
    """
    API endpoint to get all devices in JSON format.
    
    This endpoint provides a REST API for external applications
    to retrieve all device information from the database.
    
    Returns:
        JSON response containing all device data
    """
    # Get all devices from database
    devices = Device.query.all()
    
    # Convert devices to JSON-serializable format
    devices_list = [{
        'id': d.id,
        'ip': d.ip,
        'mac': d.mac,
        'hostname': d.hostname,
        'custom_name': d.custom_name,
        'vendor': d.vendor,
        'device_type': d.device_type,
        'risk_score': d.risk_score,
        'status': d.status,
        'is_known': d.is_known,
        'ignore': d.ignore,
        'first_seen': d.first_seen.isoformat() if d.first_seen else None,
        'last_seen': d.last_seen.isoformat() if d.last_seen else None
    } for d in devices]
    
    # Return JSON response
    return jsonify(devices_list)

@app.route('/api/alerts')
def api_alerts():
    """
    API endpoint to get all alerts in JSON format.
    
    This endpoint provides a REST API for external applications
    to retrieve all security alerts from the database.
    
    Returns:
        JSON response containing all alert data
    """
    # Get all alerts from database
    alerts = Alert.query.all()
    
    # Convert alerts to JSON-serializable format
    alerts_list = [{
        'id': a.id,
        'timestamp': a.timestamp.isoformat() if a.timestamp else None,
        'type': a.type,
        'message': a.message,
        'severity': a.severity,
        'device_id': a.device_id
    } for a in alerts]
    
    # Return JSON response
    return jsonify(alerts_list)

@app.route('/api/network')
def api_network():
    """
    API endpoint to get network overview statistics.
    
    This endpoint provides a REST API for external applications
    to retrieve network statistics including device counts and alert counts.
    
    Returns:
        JSON response containing network overview data
    """
    # Get all devices from database
    devices = Device.query.all()
    
    # Calculate network statistics
    network_data = {
        'total_devices': len(devices),
        'online_devices': len([d for d in devices if d.status == 'online']),
        'unknown_devices': len([d for d in devices if not d.is_known]),
        'alerts_count': Alert.query.count()
    }
    return jsonify(network_data)

@app.route('/api/scans')
def api_scans():
    """
    API endpoint to get all scan records in JSON format.
    
    This endpoint provides a REST API for external applications
    to retrieve all network scan records from the database.
    
    Returns:
        JSON response containing all scan data
    """
    # Get all scan records from database
    scans = Scan.query.all()
    
    # Convert scans to JSON-serializable format
    scans_list = [{
        'id': s.id,
        'timestamp': s.timestamp.isoformat() if s.timestamp else None,
        'subnet': s.subnet,
        'duration': s.duration,
        'device_count': s.device_count
    } for s in scans]
    
    # Return JSON response
    return jsonify(scans_list)

if __name__ == '__main__':
    """
    Main entry point for the Flask application.
    
    This block runs the Flask development server when the script
    is executed directly. In production, use a proper WSGI server.
    """
    # Run Flask app in debug mode for development
    app.run(debug=True)
