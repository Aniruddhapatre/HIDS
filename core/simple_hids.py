# core/simple_hids.py - Alternative using packetpy
import threading
import time
from packetpy import WinRawSniffer
from core.ml_detector import MLDetector
from core.threat_intel import ThreatIntel
from core.firewall_controller import FirewallController

class SimpleHIDSEngine:
    def __init__(self):
        self.ml_detector = MLDetector()
        self.threat_intel = ThreatIntel()
        self.firewall = FirewallController()
        self.sniffer = None
        
    def packet_callback(self, packet_data):
        """Process each captured packet"""
        # Extract IP info from packet_data
        src_ip = packet_data.get('src_ip', 'unknown')
        
        # Check with ML model (simplified)
        is_malicious = self.check_packet_ml(packet_data)
        
        if is_malicious:
            self.firewall.redirect_attacker(src_ip)
    
    def start(self, interface_ip):
        """Start sniffing on specified interface IP"""
        self.sniffer = WinRawSniffer(
            iface_ip=interface_ip,
            timeout=0  # continuous
        )
        self.sniffer.start(self.packet_callback)