"""
NetAtlas MAC Vendor Lookup Module
=================================
This module provides MAC address to vendor lookup functionality
using online APIs and local fallback patterns.

Author: NetAtlas Development Team
Version: 1.0.0
"""

# Standard library imports
import requests
import os
import re

# Path to local OUI database file
oui_file = os.path.join(os.path.dirname(__file__), '..', 'database', 'oui.txt')

def download_oui():
    """
    Download OUI database from IEEE website.
    
    This function attempts to download the official IEEE OUI database
    for local MAC vendor lookup. Currently uses fallback approach due
    to potential access restrictions.
    
    Returns:
        bool: True if download successful, False otherwise
    """
    try:
        # Use IEEE's public API for MAC vendor lookup
        url = 'https://macvendors.co/api/v2/vlookup/'
        
        # For now, we'll use a local fallback approach since direct download may be blocked
        return False
    except:
        return False

def lookup_vendor(mac):
    """
    Look up vendor information for a MAC address.
    
    This function attempts to identify the vendor of a network device
    by its MAC address using online APIs and local fallback patterns.
    
    Args:
        mac (str): MAC address in various formats (with/without separators)
    
    Returns:
        str: Vendor company name or 'Unknown' if unable to identify
    """
    try:
        # Clean MAC address and extract OUI (first 3 octets)
        mac_clean = mac.upper().replace(':', '').replace('-', '').replace('.', '')
        
        if len(mac_clean) >= 6:
            oui = mac_clean[:6]
            
            # Try macvendors.com API first
            try:
                response = requests.get(f'https://macvendors.co/api/v2/vlookup/{oui}', timeout=2)
                if response.status_code == 200:
                    data = response.json()
                    if 'data' in data and 'vendor_company_name' in data['data']:
                        return data['data']['vendor_company_name']
            except:
                pass
            
            # Try maclookup API as fallback
            try:
                response = requests.get(f'https://api.maclookup.app/v2/macs/{oui}', timeout=2)
                if response.status_code == 200:
                    data = response.json()
                    if 'company' in data:
                        return data['company']
            except:
                pass
                
    except:
        pass
    
    # Fallback to local vendor pattern matching
    mac_lower = mac.lower()
    
    # Common vendor MAC address patterns
    if 'b8:27:' in mac_lower or 'dc:a6:' in mac_lower or 'e4:5f:' in mac_lower:
        return 'Raspberry Pi Foundation'
    elif '00:1b:44:' in mac_lower or '00:1d:c9:' in mac_lower:
        return 'Apple Inc.'
    elif '00:16:32:' in mac_lower or '00:1c:b3:' in mac_lower:
        return 'Dell Inc.'
    elif '00:1e:c9:' in mac_lower or '00:21:70:' in mac_lower:
        return 'Intel Corporation'
    elif '00:0d:93:' in mac_lower or '00:15:5d:' in mac_lower:
        return 'Microsoft Corporation'
    elif '28:cf:e9:' in mac_lower or 'a0:a8:cd:' in mac_lower:
        return 'Google Inc.'
    elif 'f8:8f:ca:' in mac_lower or '40:b3:25:' in mac_lower:
        return 'Samsung Electronics'
    elif '00:17:c4:' in mac_lower or '00:21:00:' in mac_lower:
        return 'Cisco Systems'
    elif '00:04:23:' in mac_lower or '00:90:f5:' in mac_lower:
        return 'HP Inc.'
    elif '70:85:c2:' in mac_lower or '00:e0:4c:' in mac_lower:
        return 'TP-Link'
    elif '00:12:1f:' in mac_lower or '00:12:17:' in mac_lower:
        return 'Netgear'
    elif '00:1c:f0:' in mac_lower or '00:26:24:' in mac_lower:
        return 'Xiaomi Communications'
    
    # Return 'Unknown' if no patterns match
    return 'Unknown'
