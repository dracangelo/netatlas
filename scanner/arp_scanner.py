"""
NetAtlas ARP Scanner Module
===========================
This module provides network scanning functionality using ARP requests.
It includes functions for device discovery, classification, and network analysis.

Author: NetAtlas Development Team
Version: 1.0.0
"""

# Optional NetBIOS import for hostname resolution
try:
    from nmb.NetBIOS import NetBIOS
except ImportError:
    NetBIOS = None

# Scapy imports for packet crafting and network scanning
from scapy.all import ARP, Ether, srp, IP, ICMP, sr1

# Standard library imports
import os
import json
import socket
import netifaces
import ipaddress

# Custom imports for MAC vendor lookup
from utils.mac_lookup import lookup_vendor

def get_local_ip_and_subnet():
    """
    Get the local IP address and subnet for network scanning.
    
    This function identifies the default network interface and returns
    the network subnet in CIDR notation for scanning purposes.
    
    Returns:
        str: Network subnet in CIDR format (e.g., '192.168.1.0/24')
             Returns fallback '192.168.1.0/24' if unable to detect
    """
    import netifaces
    import ipaddress
    
    # Get system gateways to find default interface
    gws = netifaces.gateways()
    
    if netifaces.AF_INET in gws['default']:
        # Get the default gateway interface
        default_gateway = gws['default'][netifaces.AF_INET][1]
        
        # Get IP addresses for the default interface
        addrs = netifaces.ifaddresses(default_gateway)
        
        if netifaces.AF_INET in addrs:
            # Find the first IPv4 address with netmask
            for addr in addrs[netifaces.AF_INET]:
                if 'addr' in addr and 'netmask' in addr:
                    ip = addr['addr']
                    mask = addr['netmask']
                    
                    # Create network object and return CIDR notation
                    network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    return str(network)
    
    # Fallback to common home network if detection fails
    return '192.168.1.0/24'

def get_gateway_info():
    """
    Get the default gateway IP and MAC address.
    
    This function identifies the default gateway and uses ARP requests
    to determine its MAC address for security monitoring purposes.
    
    Returns:
        tuple: (gateway_ip, gateway_mac) or (None, None) if unable to detect
    """
    # Get system gateways
    gws = netifaces.gateways()
    
    if netifaces.AF_INET in gws['default']:
        # Get default gateway IP
        gateway_ip = gws['default'][netifaces.AF_INET][0]
        
        # Send ARP request to get gateway MAC address
        arp = ARP(pdst=gateway_ip)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        
        # Send packet and wait for response
        result = srp(packet, timeout=3, verbose=0)[0]
        
        # Extract MAC address from ARP response
        for sent, received in result:
            if received.psrc == gateway_ip:
                gateway_mac = received.hwsrc
                return gateway_ip, gateway_mac
    
    return None, None

def classify_device(vendor, hostname, open_ports=[], ttl=None):
    """
    Classify device type based on vendor, hostname, and open ports.
    
    This function uses heuristics to determine the type of device
    (laptop, mobile, IoT, printer, etc.) based on available information.
    
    Args:
        vendor (str): Device vendor name from MAC lookup
        hostname (str): Device hostname from network resolution
        open_ports (list): List of open ports on the device
        ttl (int): TTL value from ping response
    
    Returns:
        str: Device type classification
    """
    vendor_lower = vendor.lower()
    hostname_lower = hostname.lower()
    
    # Check for printers (common printer ports)
    if 9100 in open_ports:
        return 'Printer'
    
    # Check for cameras and IoT devices (RTSP port)
    if 554 in open_ports:
        return 'Camera/IoT'
    
    # Apple devices (laptops, mobile devices)
    if 'apple' in vendor_lower:
        return 'Laptop/Mobile'
    
    # PC manufacturers (laptops/desktops)
    if 'microsoft' in vendor_lower or 'dell' in vendor_lower or 'lenovo' in vendor_lower or 'hp' in vendor_lower:
        return 'Laptop/Desktop'
    
    # Printer manufacturers
    if 'canon' in vendor_lower or 'epson' in vendor_lower:
        return 'Printer'
    
    # IoT device manufacturers
    if 'xiaomi' in vendor_lower or 'tplink' in vendor_lower or 'samsung' in vendor_lower:
        return 'IoT Device'
    
    # Mobile device hostname patterns
    if hostname_lower.startswith('android-') or hostname_lower.startswith('iphone-'):
        return 'Mobile'
    
    # Network infrastructure
    if 'router' in hostname_lower or 'gateway' in hostname_lower:
        return 'Router'
    
    # TTL-based classification (lower TTL typically indicates computers)
    if ttl is not None and ttl <= 64:
        return 'Laptop/Desktop'
    
    # Default classification if no patterns match
    return 'Unknown'

def get_ttl(ip):
    """
    Get the TTL (Time To Live) value from a ping response.
    
    This function sends an ICMP ping packet to the target IP
    and extracts the TTL value from the response, which can
    help identify the operating system type.
    
    Args:
        ip (str): Target IP address
    
    Returns:
        int: TTL value from ping response, or None if no response
    """
    # Create ICMP ping packet
    packet = IP(dst=ip)/ICMP()
    
    # Send packet and wait for response
    reply = sr1(packet, timeout=1, verbose=0)
    
    # Extract TTL from response if available
    if reply and reply.haslayer(IP):
        return reply[IP].ttl
    
    return None

def tcp_probe(ip):
    """
    Probe common TCP ports to identify open services.
    
    This function attempts to connect to a list of common ports
    to determine which services are running on the target device.
    
    Args:
        ip (str): Target IP address
    
    Returns:
        list: List of open port numbers
    """
    # Common ports to check for service identification
    common_ports = [22, 80, 443, 21, 25, 53, 110, 143, 993, 995, 3389, 9100, 554]
    open_ports = []
    
    # Test each port with a TCP connection attempt
    for port in common_ports:
        try:
            # Create TCP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            
            # Attempt connection
            result = sock.connect_ex((ip, port))
            
            # Port is open if connection succeeds
            if result == 0:
                open_ports.append(port)
            
            # Close socket
            sock.close()
        except:
            # Ignore connection errors and continue
            pass
    
    return open_ports

def scan_network(subnet):
    """
    Perform comprehensive network scan using ARP requests.
    
    This is the main scanning function that discovers all devices
    on the network, gathers information about each device, and
    classifies them by type.
    
    Args:
        subnet (str): Network subnet in CIDR format (e.g., '192.168.1.0/24')
    
    Returns:
        list: List of device dictionaries with comprehensive device information
    """
    # Craft ARP request packet for network discovery
    arp = ARP(pdst=subnet)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    # Send ARP request and receive responses
    result = srp(packet, timeout=3, verbose=0)[0]

    # Load known devices database for classification
    known_file = os.path.join(os.path.dirname(__file__), '..', 'database', 'known_devices.json')
    try:
        with open(known_file, 'r') as f:
            known_macs = json.load(f)
    except:
        # Create empty list if file doesn't exist or is invalid
        known_macs = []

    # Process each discovered device
    devices = []
    for sent, received in result:
        # Extract IP and MAC from ARP response
        ip = received.psrc
        mac = received.hwsrc
        
        # Look up vendor information from MAC address
        vendor = lookup_vendor(mac)
        
        # Try multiple hostname resolution methods
        hostname = "Unknown"
        
        # Method 1: Standard reverse DNS lookup
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except:
            pass
        
        # Method 2: NetBIOS name resolution (for Windows systems)
        if hostname == "Unknown":
            hostname = get_netbios_name(ip) or "Unknown"
        
        # Method 3: Try to resolve via common hostname patterns
        if hostname == "Unknown":
            try:
                # Try common hostname patterns for the IP
                ip_parts = ip.split('.')
                common_hostnames = [
                    f"device-{ip_parts[3]}",
                    f"host-{ip_parts[3]}",
                    f"pc-{ip_parts[3]}",
                    f"client-{ip_parts[3]}"
                ]
                for test_hostname in common_hostnames:
                    try:
                        test_ip = socket.gethostbyname(test_hostname)
                        if test_ip == ip:
                            hostname = test_hostname
                            break
                    except:
                        pass
            except:
                pass
        
        # Perform additional device analysis
        open_ports = tcp_probe(ip)
        ttl = get_ttl(ip)
        
        # Check if device is in known devices database
        is_known = mac.upper() in [k.upper() for k in known_macs]
        
        # Classify device type
        device_type = classify_device(vendor, hostname, open_ports, ttl)
        
        # Calculate risk score based on various factors
        risk_score = 0
        
        # Unknown devices are higher risk
        if not is_known:
            risk_score += 20
        
        # Unknown vendor increases risk
        if vendor == "Unknown":
            risk_score += 10
        
        # Unknown hostname increases risk
        if hostname == "Unknown":
            risk_score += 5
        
        # Unknown device type increases risk
        if device_type == "Unknown":
            risk_score += 5
        
        # IoT devices often have security vulnerabilities
        if device_type.lower() == 'iot':
            risk_score += 10
        
        # Network infrastructure is lower risk (expected)
        if 'router' in hostname.lower() or 'gateway' in hostname.lower():
            risk_score -= 10
        
        # Mobile devices are moderate risk
        if 'android-' in hostname.lower() or 'iphone-' in hostname.lower():
            risk_score += 5
        
        # Possible MAC randomization (unknown hostname but known vendor)
        if not is_known and hostname == "Unknown" and vendor != "Unknown":
            risk_score += 15
        
        # Create device dictionary with all collected information
        devices.append({
            'ip': ip,
            'mac': mac,
            'hostname': hostname,
            'vendor': vendor,
            'device_type': device_type,
            'is_known': is_known,
            'risk_score': risk_score,
            'status': 'online',
            'open_ports': open_ports,
            'ttl': ttl
        })

    # Return list of all discovered devices
    return devices

def get_netbios_name(ip):
    """
    Get NetBIOS name for an IP address.
    
    This function attempts to resolve the NetBIOS name of a device,
    which is commonly used by Windows systems for hostname resolution.
    
    Args:
        ip (str): Target IP address
    
    Returns:
        str: NetBIOS hostname or None if unable to resolve
    """
    if NetBIOS is None:
        return None
    
    try:
        # Create NetBIOS client and query for name
        nb = NetBIOS()
        name = nb.queryIPForName(ip)
        return name
    except:
        return None
