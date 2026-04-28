# core/hids_engine.py - COMPLETELY NPCAP-FREE VERSION
import socket
import struct
import threading
import queue
import time
from collections import defaultdict
from datetime import datetime
import select

from core.ml_detector import MLDetector
from core.threat_intel import ThreatIntel
from core.firewall_controller import FirewallController
from utils.logger import get_logger
from config.settings import SYN_THRESHOLD, FAILED_LOGIN_THRESHOLD

class HIDSEngine:
    def __init__(self):
        self.logger = get_logger('HIDSEngine')
        self.ml_detector = MLDetector()
        self.threat_intel = ThreatIntel()
        self.firewall = FirewallController()
        
        # Statistics tracking
        self.syn_count = defaultdict(int)
        self.failed_logins = defaultdict(int)
        self.packet_queue = queue.Queue()
        self.alert_queue = queue.Queue()
        self.running = False
        
        # Start background threads
        self.start_workers()
        
    def start_workers(self):
        """Start background processing threads"""
        # Alert processor thread
        threading.Thread(target=self.process_alerts, daemon=True).start()
        
        # Cleanup thread
        threading.Thread(target=self.cleanup_stats, daemon=True).start()
        
    def create_raw_socket(self):
        """Create a raw socket for packet capture (no Npcap needed)"""
        try:
            # Create raw socket that receives all IP packets
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            
            # Get the IP address of the interface
            hostname = socket.gethostname()
            ip_address = socket.gethostbyname(hostname)
            
            # Bind to the interface
            sock.bind((ip_address, 0))
            
            # Include IP headers
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            # Set socket to non-blocking mode
            sock.setblocking(False)
            
            self.logger.info(f"Raw socket created successfully on {ip_address}")
            return sock
        except Exception as e:
            self.logger.error(f"Failed to create raw socket: {e}")
            return None
    
    def parse_ip_header(self, packet):
        """Parse IP header from raw packet"""
        try:
            # IP header is first 20 bytes
            ip_header = packet[0:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
            
            version_ihl = iph[0]
            ihl = version_ihl & 0xF
            ip_header_length = ihl * 4
            
            # Extract source and destination IP
            src_ip = socket.inet_ntoa(iph[8])
            dst_ip = socket.inet_ntoa(iph[9])
            
            # Protocol
            protocol = iph[6]
            
            # Total length
            total_length = iph[2]
            
            # Get protocol type name
            proto_name = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(protocol, f'OTHER({protocol})')
            
            # Get TCP/UDP ports if present
            src_port = 0
            dst_port = 0
            
            if protocol == 6 and len(packet) >= ip_header_length + 20:  # TCP
                tcp_header = packet[ip_header_length:ip_header_length+20]
                tcp = struct.unpack('!HHLLBBHHH', tcp_header[:20])
                src_port = tcp[0]
                dst_port = tcp[1]
                
                # Get TCP flags
                flags = tcp[5]
                syn_flag = (flags & 0x02) != 0
                
                # Track SYN packets for flood detection
                if syn_flag:
                    self.syn_count[src_ip] += 1
                    
            elif protocol == 17 and len(packet) >= ip_header_length + 8:  # UDP
                udp_header = packet[ip_header_length:ip_header_length+8]
                udp = struct.unpack('!HHHH', udp_header)
                src_port = udp[0]
                dst_port = udp[1]
            
            return {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': proto_name,
                'proto_num': protocol,
                'src_port': src_port,
                'dst_port': dst_port,
                'length': total_length,
                'syn_flag': syn_flag if protocol == 6 else False
            }
        except Exception as e:
            self.logger.debug(f"Error parsing packet: {e}")
            return None
    
    def capture_packets(self, interface_name):
        """Capture packets using raw sockets (no Npcap)"""
        sock = self.create_raw_socket()
        if not sock:
            self.logger.error("Failed to create raw socket. Make sure you're running as Administrator.")
            return
        
        self.running = True
        self.logger.info(f"Packet capture started on {interface_name}")
        
        while self.running:
            try:
                # Check if data is available (timeout 1 second)
                ready = select.select([sock], [], [], 1)
                if ready[0]:
                    packet, addr = sock.recvfrom(65535)
                    
                    # Parse packet
                    packet_info = self.parse_ip_header(packet)
                    
                    if packet_info:
                        # Queue for processing
                        self.packet_queue.put(packet_info)
                        
                        # Quick SYN flood check
                        if packet_info['protocol'] == 'TCP' and packet_info.get('syn_flag', False):
                            src_ip = packet_info['src_ip']
                            if self.syn_count[src_ip] > SYN_THRESHOLD:
                                self.alert_queue.put({
                                    'type': 'syn_flood',
                                    'ip': src_ip,
                                    'count': self.syn_count[src_ip],
                                    'confidence': 0.9
                                })
            except Exception as e:
                self.logger.error(f"Packet capture error: {e}")
                time.sleep(1)
        
        sock.close()
    
    def process_packet(self, packet_info):
        """Process a single packet"""
        src_ip = packet_info['src_ip']
        
        # ML-based detection (if you have packet features)
        # This would call your ML model with extracted features
        # is_malicious, confidence = self.ml_detector.predict_from_packet(packet_info)
        
        # For now, we'll use simple heuristics
        confidence = 0
        
        # Check for port scan behavior
        if packet_info['protocol'] == 'TCP' and packet_info.get('syn_flag', False):
            if self.syn_count[src_ip] > SYN_THRESHOLD * 0.5:
                confidence = 0.6
            if self.syn_count[src_ip] > SYN_THRESHOLD:
                confidence = 0.9
        
        # Check IP reputation
        reputation = self.threat_intel.check_ip_abuseipdb(src_ip)
        if reputation and reputation['abuse_confidence_score'] > 50:
            confidence = max(confidence, reputation['abuse_confidence_score'] / 100)
            self.alert_queue.put({
                'type': 'threat_intel',
                'ip': src_ip,
                'confidence': confidence,
                'reputation': reputation
            })
        
        # Trigger alert if confidence is high enough
        if confidence > 0.7:
            self.alert_queue.put({
                'type': 'suspicious_traffic',
                'ip': src_ip,
                'confidence': confidence,
                'packet_info': f"{packet_info['protocol']} {packet_info['src_port']}->{packet_info['dst_port']}"
            })
    
    def packet_processor(self):
        """Background packet processor"""
        while self.running:
            try:
                packet_info = self.packet_queue.get(timeout=1)
                self.process_packet(packet_info)
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.error(f"Error processing packet: {e}")
    
    def process_alerts(self):
        """Process and act on alerts"""
        while self.running:
            try:
                alert = self.alert_queue.get(timeout=1)
                
                # Log alert
                self.logger.warning(f"Alert: {alert['type']} from {alert['ip']} (confidence: {alert['confidence']:.2f})")
                
                # Take action based on alert type and confidence
                if alert['confidence'] > 0.8:
                    # High confidence - redirect to honeypot
                    self.firewall.redirect_attacker(alert['ip'])
                    
                    # Report to AbuseIPDB for confirmed attacks
                    if alert['type'] == 'syn_flood':
                        self.threat_intel.report_ip(
                            alert['ip'],
                            "14",  # Category 14: Brute-Force
                            f"SYN flood detected: {alert['count']} packets/sec"
                        )
                
                elif alert['confidence'] > 0.5:
                    # Medium confidence - monitor
                    self.logger.info(f"Monitoring {alert['ip']} for further activity")
                    
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.error(f"Error processing alert: {e}")
    
    def cleanup_stats(self):
        """Clean up old statistics"""
        while self.running:
            time.sleep(60)  # Run every minute
            
            # Clear SYN counts periodically
            for ip in list(self.syn_count.keys()):
                # Decrement counts gradually
                self.syn_count[ip] = max(0, self.syn_count[ip] - 10)
                if self.syn_count[ip] == 0:
                    del self.syn_count[ip]
    
    def start(self, interface="Ethernet"):
        """Start the HIDS engine"""
        self.logger.info(f"Starting HIDS on interface {interface}")
        print(f"[+] HIDS Engine started on {interface}")
        print(f"[+] Using raw socket capture (no Npcap required)")
        print("[+] Make sure you're running as Administrator!")
        print("[+] Monitoring for threats...")
        
        self.running = True
        
        # Start packet processor thread
        processor_thread = threading.Thread(target=self.packet_processor, daemon=True)
        processor_thread.start()
        
        # Start packet capture (this blocks)
        try:
            self.capture_packets(interface)
        except KeyboardInterrupt:
            self.logger.info("Packet capture stopped by user")
        finally:
            self.running = False