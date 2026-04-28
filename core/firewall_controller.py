import subprocess
import json
import time
from utils.logger import get_logger
from config.settings import REDIRECT_TIMEOUT, HONEYPOT_PORT

class FirewallController:
    def __init__(self):
        self.logger = get_logger('FirewallController')
        self.nft_table = "inet attacker_redirect"
        self.redirect_set = "attackers"
        self.init_firewall()
        
    def init_firewall(self):
        """Initialize nftables with redirect rules"""
        try:
            # Create nftables configuration
            nft_rules = f'''
table {self.nft_table} {{
    set {self.redirect_set} {{
        type ipv4_addr
        flags timeout
        size 1000
    }}
    
    chain prerouting {{
        type filter hook prerouting priority -150; policy accept;
        ip saddr @{self.redirect_set} tcp dport {{22,80,443,8080}} redirect to :{HONEYPOT_PORT}
    }}
    
    chain input {{
        type filter hook input priority 0; policy accept;
        # Add detection rules here if needed
    }}
}}
'''
            # Apply rules
            cmd = f"echo '{nft_rules}' | nft -f -"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.logger.info("Firewall initialized successfully")
            else:
                self.logger.error(f"Firewall init failed: {result.stderr}")
                
        except Exception as e:
            self.logger.error(f"Error initializing firewall: {e}")
    
    def redirect_attacker(self, ip_address, timeout=REDIRECT_TIMEOUT):
        """Add attacker IP to redirect set"""
        try:
            cmd = f"nft add element {self.nft_table} {self.redirect_set} {{ {ip_address} timeout {timeout}s }}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.logger.info(f"Attacker {ip_address} redirected to honeypot (timeout: {timeout}s)")
                return True
            else:
                self.logger.error(f"Failed to redirect {ip_address}: {result.stderr}")
                
        except Exception as e:
            self.logger.error(f"Error redirecting attacker: {e}")
            
        return False
    
    def remove_redirect(self, ip_address):
        """Remove IP from redirect set"""
        try:
            cmd = f"nft delete element {self.nft_table} {self.redirect_set} {{ {ip_address} }}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.logger.info(f"Removed {ip_address} from redirect set")
                return True
                
        except Exception as e:
            self.logger.error(f"Error removing redirect: {e}")
            
        return False
    
    def list_redirected_ips(self):
        """List all currently redirected IPs"""
        try:
            cmd = f"nft list set {self.nft_table} {self.redirect_set}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Parse output to extract IPs
                ips = []
                for line in result.stdout.split('\n'):
                    if 'elements = {' in line:
                        elements = line.split('{')[1].split('}')[0]
                        for elem in elements.split(','):
                            ip = elem.strip().split()[0]
                            if ip:
                                ips.append(ip)
                return ips
                
        except Exception as e:
            self.logger.error(f"Error listing redirected IPs: {e}")
            
        return []
    
    def block_ip(self, ip_address):
        """Completely block an IP (for repeat offenders)"""
        try:
            cmd = f"nft add rule {self.nft_table} input ip saddr {ip_address} drop"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.logger.info(f"Blocked {ip_address}")
                return True
                
        except Exception as e:
            self.logger.error(f"Error blocking IP: {e}")
            
        return False
    
    def get_redirect_stats(self):
        """Get statistics about redirected traffic"""
        try:
            cmd = f"nft list chain {self.nft_table} prerouting"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            stats = {
                'total_redirects': len(self.list_redirected_ips()),
                'packets_redirected': 0,
                'bytes_redirected': 0
            }
            
            # Parse counter if available
            for line in result.stdout.split('\n'):
                if 'counter packets' in line:
                    parts = line.split()
                    for i, part in enumerate(parts):
                        if part == 'packets':
                            stats['packets_redirected'] = int(parts[i-1])
                        if part == 'bytes':
                            stats['bytes_redirected'] = int(parts[i-1])
                            
            return stats
            
        except Exception as e:
            self.logger.error(f"Error getting stats: {e}")
            
        return stats