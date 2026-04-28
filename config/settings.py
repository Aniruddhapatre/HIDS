# config/settings.py - COMPLETE VERSION
import os
from pathlib import Path

# ===========================================
# BASE PATHS
# ===========================================
BASE_DIR = Path(__file__).parent.parent

# Ensure directories exist
LOG_DIR = BASE_DIR / "logs"
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"

# Create directories if they don't exist
LOG_DIR.mkdir(exist_ok=True)
DATA_DIR.mkdir(exist_ok=True)
MODELS_DIR.mkdir(exist_ok=True)

# ===========================================
# DATABASE
# ===========================================
DB_PATH = DATA_DIR / "cybertrap.db"

# ===========================================
# MODEL PATHS
# ===========================================
MODEL_PATH = MODELS_DIR / "random_forest_model.pkl"
SCALER_PATH = MODELS_DIR / "scaler.pkl"
ENCODER_PATH = MODELS_DIR / "target_encoder.pkl"
FEATURE_NAMES_PATH = MODELS_DIR / "feature_names.pkl"
CLASS_MAPPING_PATH = MODELS_DIR / "class_mapping.json"
METADATA_PATH = MODELS_DIR / "metadata.json"

# ===========================================
# API KEYS
# ===========================================
ABUSEIPDB_API_KEY = "a0d99dc2baa73498673e3c7da657711e01c0561e41eec6a83953e06cfeb9e190181ebe6cc5a2f793"  # Get from https://www.abuseipdb.com/

# ===========================================
# NETWORK SETTINGS
# ===========================================
MONITOR_INTERFACE = "192.168.213.1"  # Change to your network interface
HONEYPOT_PORT = 2222
REAL_SSH_PORT = 22222
REAL_HTTP_PORT = 8080
REAL_HTTPS_PORT = 8443

# ===========================================
# DETECTION THRESHOLDS
# ===========================================
# Network thresholds
SYN_THRESHOLD = 50  # SYN packets per minute
PORT_SCAN_THRESHOLD = 20  # Ports scanned per minute
FAILED_LOGIN_THRESHOLD = 5  # Failed logins per 5 minutes

# ML thresholds
ML_CONFIDENCE_THRESHOLD = 0.7  # Minimum confidence to trigger alert
ML_BATCH_SIZE = 100  # Number of packets to batch for ML processing

# Threat intelligence thresholds
ABUSEIPDB_CONFIDENCE_THRESHOLD = 50  # Minimum abuse confidence score to trigger alert
THREAT_INTEL_CACHE_HOURS = 24  # How long to cache threat intel results

# ===========================================
# REDIRECTION SETTINGS
# ===========================================
REDIRECT_TIMEOUT = 3600  # 1 hour in seconds
MAX_REDIRECT_IPS = 1000
AUTO_BLOCK_THRESHOLD = 3  # Number of offenses before auto-block

# ===========================================
# HONEYPOT SETTINGS
# ===========================================
HONEYPOT_SERVICES = ['ssh', 'http', 'ftp', 'telnet']  # Services to emulate
HONEYPOT_BANNERS = {
    'ssh': 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6',
    'http': 'Apache/2.4.41 (Ubuntu)',
    'ftp': '220 (vsFTPd 3.0.3)',
    'telnet': 'Welcome to Ubuntu 20.04 LTS'
}

# ===========================================
# LOGGING SETTINGS
# ===========================================
LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_MAX_SIZE = 10 * 1024 * 1024  # 10 MB
LOG_BACKUP_COUNT = 5

# ===========================================
# DASHBOARD SETTINGS
# ===========================================
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
DASHBOARD_DEBUG = False

# ===========================================
# ALERTING SETTINGS
# ===========================================
ALERT_EMAIL = None  # Set to email address to enable email alerts
ALERT_SLACK_WEBHOOK = None  # Set to Slack webhook URL to enable Slack alerts

# ===========================================
# PERFORMANCE SETTINGS
# ===========================================
MAX_PACKET_QUEUE_SIZE = 10000
CLEANUP_INTERVAL = 300  # Clean up old flows every 5 minutes
FLOW_TIMEOUT = 300  # Consider flow inactive after 5 minutes