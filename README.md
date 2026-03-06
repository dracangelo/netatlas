# NetAtlas – Home Network Device Scanner & Security Dashboard

A comprehensive network discovery and monitoring tool that scans your local network, identifies devices, detects suspicious activity, and provides a user-friendly security dashboard with visualizations.

## Description

NetAtlas is designed to help home users and small businesses monitor their network security by discovering all devices on the LAN, identifying manufacturers via MAC addresses, classifying devices using various heuristics (including open ports and TTL values), and flagging unknown or potentially malicious connections. It features continuous monitoring, alerting, reporting, and a web-based dashboard for easy management.

## Features

### Core Functionality
- **Network Discovery**: ARP-based scanning with ICMP ping sweep and optional TCP probing
- **Device Identification**: MAC vendor lookup, hostname resolution (DNS, NetBIOS, mDNS), and manufacturer detection
- **Device Classification**: Automatic categorization using vendor, hostname patterns, open ports, and TTL values (Mobile, Laptop, Printer, IoT, Router, etc.)
- **Security Detection**: Unknown device flagging, risk scoring, MAC randomization detection, ARP spoofing detection, IP-MAC mismatch detection

### Database & Persistence
- SQLite database for storing device information, scan history, alerts, and device changes over time
- Tracks first seen, last seen, IP changes, and device history

### Web Dashboard
- Clean, responsive UI built with Flask, Bootstrap, and Chart.js
- Dashboard with network overview, device table, charts (device types, vendors, online/offline, most active devices)
- Individual device detail pages with history, notes, and management options
- Network map visualization using Vis.js
- Alerts page for security events
- Settings page for configuration

### Monitoring & Automation
- Continuous network monitoring with configurable intervals (default 5 minutes)
- Automatic alerts for new devices, suspicious activity, and changes
- Scheduled scans and change detection

### Reporting & Export
- Export device lists in CSV, JSON, and PDF formats
- Export alerts in JSON format
- Network inventory reports

### Device Management
- Mark devices as known/trusted
- Tag and rename devices
- Add notes and custom names
- Ignore specific devices

### API Layer
- RESTful API endpoints for integration:
  - `/api/devices`: List all devices
  - `/api/alerts`: List all alerts
  - `/api/network`: Network overview stats
  - `/api/scans`: Scan history

### Performance & Security
- Optimized scanning with caching (vendor lookups)
- Secure handling of network data
- Root privileges required for scanning

## Requirements

- Python 3.6+
- Root privileges for network scanning (ARP requires raw sockets)
- Linux/macOS/Windows (with appropriate permissions)

## Installation

1. Clone or download the repository:
   ```
   git clone https://github.com/yourusername/netatlas.git
   cd netatlas
   ```

2. Create a virtual environment (optional but recommended):
   ```
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

4. Run the database initialization (if needed):
   The app will create the database automatically on first run.

## Usage

1. Run the Flask application:
   ```
   sudo ./.venv/bin/python api/routes.py  # Requires root for scanning
   ```
   The dashboard will be available at http://localhost:5000

2. Access the dashboard:
   - **Dashboard (/)**: Overview of network, devices, charts, and recent activity
   - **Devices**: Table of all discovered devices with filtering and sorting
   - **Device Details (/device/<id>)**: Detailed view of a specific device
   - **Network Map (/network-map)**: Visual representation of the network
   - **Alerts (/alerts)**: List of security alerts and events
   - **Settings (/settings)**: Configuration options

3. Perform a manual scan:
   - Click "Scan Network" on the dashboard
   - The scan will discover devices and update the database

4. Enable monitoring:
   - Click "Start Monitoring" to enable continuous scanning every 5 minutes

5. Manage devices:
   - View device details and add notes/custom names
   - Mark devices as known or ignore them
   - Export reports in various formats

## API Usage

The REST API allows programmatic access to NetAtlas data:

```bash
# Get all devices
curl http://localhost:5000/api/devices

# Get network stats
curl http://localhost:5000/api/network

# Get alerts
curl http://localhost:5000/api/alerts

# Get scan history
curl http://localhost:5000/api/scans
```

## Configuration

- **Known Devices**: Initially empty; mark devices as known via the UI
- **Scan Interval**: Currently fixed at 5 minutes; can be modified in `api/routes.py`
- **Database**: SQLite file `database/netatlas.db` created automatically
- **Logs**: Scan logs saved to `logs/network_scan.log`

## Security Considerations

- **Permissions**: Network scanning requires root/admin privileges
- **Network Access**: Only scan networks you own or have permission to monitor
- **Data Privacy**: Device information is stored locally; no external data sharing
- **False Positives**: Security alerts may include benign events; review manually

## Project Structure

```
netatlas/
├── api/
│   └── routes.py          # Flask app and routes
├── database/
│   ├── models.py          # SQLAlchemy models
│   └── known_devices.json # Known MAC addresses
├── scanner/
│   └── arp_scanner.py     # Network scanning logic
├── utils/
│   └── mac_lookup.py      # MAC vendor lookup
├── web/
│   ├── templates/         # HTML templates
│   └── static/            # CSS/JS assets
├── logs/                  # Log files
├── requirements.txt       # Python dependencies
├── README.md              # This file
└── todo.md                # Project planning
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make changes and test thoroughly
4. Submit a pull request

## License

This project is open-source. Please ensure compliance with local laws regarding network monitoring.

## Future Enhancements

- Mobile app integration
- Email/SMS alerts
- Advanced intrusion detection
- Vulnerability scanning
- SNMP device polling
- Bandwidth monitoring
