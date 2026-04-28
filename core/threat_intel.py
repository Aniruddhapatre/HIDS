import requests
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from config.settings import ABUSEIPDB_API_KEY, DB_PATH
from utils.logger import get_logger

class ThreatIntel:
    def __init__(self):
        self.logger = get_logger('ThreatIntel')
        self.api_key = ABUSEIPDB_API_KEY
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.cache = {}
        self.init_database()
        
    def init_database(self):
        """Initialize SQLite database for caching threat intel"""
        try:
            # Ensure directory exists
            db_path = Path(DB_PATH)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            
            conn = sqlite3.connect(str(DB_PATH))
            c = conn.cursor()
            c.execute('''CREATE TABLE IF NOT EXISTS ip_reputation
                         (ip TEXT PRIMARY KEY, 
                          abuse_confidence_score INTEGER,
                          last_reported TEXT,
                          country TEXT,
                          is_whitelisted BOOLEAN,
                          total_reports INTEGER,
                          last_checked TIMESTAMP)''')
            conn.commit()
            conn.close()
            self.logger.info(f"Database initialized at {DB_PATH}")
        except Exception as e:
            self.logger.error(f"Failed to initialize database: {e}")
    
    def check_ip_abuseipdb(self, ip_address):
        """Check IP reputation using AbuseIPDB"""
        if not self.api_key or self.api_key == "YOUR_API_KEY_HERE":
            return None
            
        # Check cache first
        cached = self.get_cached_reputation(ip_address)
        if cached:
            return cached
            
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': '90'
        }
        
        try:
            response = requests.get(
                f"{self.base_url}/check",
                headers=headers,
                params=params,
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()['data']
                
                # Cache the result
                self.cache_reputation(ip_address, data)
                
                return {
                    'ip': ip_address,
                    'abuse_confidence_score': data['abuseConfidenceScore'],
                    'country': data.get('countryCode', 'Unknown'),
                    'is_whitelisted': data.get('isWhitelisted', False),
                    'last_reported': data.get('lastReportedAt'),
                    'total_reports': data.get('totalReports', 0)
                }
            else:
                self.logger.debug(f"AbuseIPDB API error: {response.status_code}")
                
        except Exception as e:
            self.logger.debug(f"Error checking AbuseIPDB: {e}")
            
        return None
    
    def get_cached_reputation(self, ip_address):
        """Get cached reputation from local database"""
        try:
            conn = sqlite3.connect(str(DB_PATH))
            c = conn.cursor()
            
            # Check if cached and not expired (24 hours)
            c.execute('''SELECT abuse_confidence_score, last_reported, country, is_whitelisted, total_reports
                         FROM ip_reputation 
                         WHERE ip = ? AND last_checked > datetime("now", "-1 day")''', 
                      (ip_address,))
            
            row = c.fetchone()
            conn.close()
            
            if row:
                return {
                    'ip': ip_address,
                    'abuse_confidence_score': row[0],
                    'last_reported': row[1],
                    'country': row[2],
                    'is_whitelisted': row[3],
                    'total_reports': row[4],
                    'cached': True
                }
        except Exception as e:
            self.logger.debug(f"Error reading cache: {e}")
            
        return None
    
    def cache_reputation(self, ip_address, data):
        """Cache reputation data in local database"""
        try:
            conn = sqlite3.connect(str(DB_PATH))
            c = conn.cursor()
            
            c.execute('''INSERT OR REPLACE INTO ip_reputation 
                         (ip, abuse_confidence_score, last_reported, country, is_whitelisted, total_reports, last_checked)
                         VALUES (?, ?, ?, ?, ?, ?, datetime("now"))''',
                      (ip_address, 
                       data['abuseConfidenceScore'],
                       data.get('lastReportedAt'),
                       data.get('countryCode', 'Unknown'),
                       data.get('isWhitelisted', False),
                       data.get('totalReports', 0)))
            
            conn.commit()
            conn.close()
        except Exception as e:
            self.logger.debug(f"Error caching data: {e}")
    
    def report_ip(self, ip_address, categories, comment=""):
        """Report an IP to AbuseIPDB"""
        if not self.api_key or self.api_key == "YOUR_API_KEY_HERE":
            return False
            
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        
        params = {
            'ip': ip_address,
            'categories': categories,
            'comment': comment[:1024]
        }
        
        try:
            response = requests.post(
                f"{self.base_url}/report",
                headers=headers,
                data=params,
                timeout=5
            )
            
            if response.status_code == 200:
                self.logger.info(f"Reported {ip_address} to AbuseIPDB")
                return True
                
        except Exception as e:
            self.logger.error(f"Error reporting IP: {e}")
            
        return False