import logging
import sys
from pathlib import Path
from config.settings import LOG_DIR, LOG_LEVEL, LOG_FORMAT

def setup_logging():
    """Setup logging configuration"""
    # Create logs directory if it doesn't exist
    LOG_DIR.mkdir(exist_ok=True)
    
    # Configure root logger
    logging.basicConfig(
        level=getattr(logging, LOG_LEVEL),
        format=LOG_FORMAT,
        handlers=[
            logging.FileHandler(LOG_DIR / "cybertrap.log"),
            logging.StreamHandler(sys.stdout)
        ]
    )

def get_logger(name):
    """Get a logger instance"""
    return logging.getLogger(name)

class AttackLogger:
    """Specialized logger for attack events"""
    
    def __init__(self):
        self.logger = get_logger('attacks')
        self.attack_log_file = LOG_DIR / "attacks.json"
        
    def log_attack(self, attack_data):
        """Log attack in JSON format"""
        import json
        from datetime import datetime
        
        attack_data['timestamp'] = datetime.now().isoformat()
        
        # Log to file
        with open(self.attack_log_file, 'a') as f:
            f.write(json.dumps(attack_data) + '\n')
        
        # Also log to regular logger
        self.logger.warning(f"Attack detected: {attack_data.get('type', 'unknown')} from {attack_data.get('src_ip', 'unknown')}")