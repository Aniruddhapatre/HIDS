import sqlite3
import json
from datetime import datetime
from pathlib import Path
from config.settings import DB_PATH

class DatabaseManager:
    def __init__(self):
        self.db_path = DB_PATH
        self.init_database()
        
    def init_database(self):
        """Initialize all database tables"""
        # Create data directory if it doesn't exist
        Path(self.db_path).parent.mkdir(exist_ok=True)
        
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Attacks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                src_ip TEXT,
                attack_type TEXT,
                confidence REAL,
                details TEXT,
                action_taken TEXT
            )
        ''')
        
        # IP reputation cache table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip TEXT PRIMARY KEY,
                abuse_confidence_score INTEGER,
                country TEXT,
                isp TEXT,
                last_reported DATETIME,
                total_reports INTEGER,
                last_checked DATETIME
            )
        ''')
        
        # Blocked/Redirected IPs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                action TEXT,
                timestamp DATETIME,
                expiry DATETIME
            )
        ''')
        
        # ML predictions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ml_predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                src_ip TEXT,
                prediction INTEGER,
                confidence REAL,
                features TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def get_connection(self):
        """Get database connection"""
        return sqlite3.connect(self.db_path)
    
    def log_attack(self, src_ip, attack_type, confidence, details, action):
        """Log an attack to database"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO attacks (timestamp, src_ip, attack_type, confidence, details, action_taken)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (datetime.now(), src_ip, attack_type, confidence, json.dumps(details), action))
        
        conn.commit()
        conn.close()
        
    def cache_ip_reputation(self, ip, data):
        """Cache IP reputation data"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO ip_reputation 
            (ip, abuse_confidence_score, country, isp, last_reported, total_reports, last_checked)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            ip, 
            data.get('abuse_confidence_score', 0),
            data.get('country', 'Unknown'),
            data.get('isp', 'Unknown'),
            data.get('last_reported'),
            data.get('total_reports', 0),
            datetime.now()
        ))
        
        conn.commit()
        conn.close()
        
    def get_cached_ip(self, ip, max_age_hours=24):
        """Get cached IP reputation if not expired"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM ip_reputation 
            WHERE ip = ? AND last_checked > datetime('now', '-? hours')
        ''', (ip, max_age_hours))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            return {
                'ip': result[0],
                'abuse_confidence_score': result[1],
                'country': result[2],
                'isp': result[3],
                'last_reported': result[4],
                'total_reports': result[5],
                'last_checked': result[6]
            }
        return None
        
    def get_stats(self):
        """Get statistics for dashboard"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        stats = {}
        
        # Total attacks
        cursor.execute("SELECT COUNT(*) FROM attacks")
        stats['total_attacks'] = cursor.fetchone()[0]
        
        # Attacks by type
        cursor.execute("SELECT attack_type, COUNT(*) FROM attacks GROUP BY attack_type")
        stats['attacks_by_type'] = dict(cursor.fetchall())
        
        # Top attacking IPs
        cursor.execute("SELECT src_ip, COUNT(*) FROM attacks GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 10")
        stats['top_attackers'] = cursor.fetchall()
        
        # Recent attacks
        cursor.execute("SELECT * FROM attacks ORDER BY timestamp DESC LIMIT 100")
        stats['recent_attacks'] = cursor.fetchall()
        
        conn.close()
        return stats