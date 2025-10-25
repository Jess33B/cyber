import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Network monitoring settings
    INTERFACE = os.getenv('NETWORK_INTERFACE', 'auto')  # 'auto' for automatic detection
    PACKET_COUNT = int(os.getenv('PACKET_COUNT', 1000))  # Number of packets to analyze
    CAPTURE_TIMEOUT = int(os.getenv('CAPTURE_TIMEOUT', 60))  # Timeout in seconds
    
    # ML Model settings
    MODEL_UPDATE_INTERVAL = int(os.getenv('MODEL_UPDATE_INTERVAL', 3600))  # 1 hour
    ANOMALY_THRESHOLD = float(os.getenv('ANOMALY_THRESHOLD', 0.95))
    THREAT_CONFIDENCE_THRESHOLD = float(os.getenv('THREAT_CONFIDENCE_THRESHOLD', 0.8))
    
    # Dashboard settings
    DASHBOARD_HOST = os.getenv('DASHBOARD_HOST', '127.0.0.1')
    DASHBOARD_PORT = int(os.getenv('DASHBOARD_PORT', 8050))
    DASHBOARD_DEBUG = os.getenv('DASHBOARD_DEBUG', 'False').lower() == 'true'
    
    # Alert settings
    ENABLE_EMAIL_ALERTS = os.getenv('ENABLE_EMAIL_ALERTS', 'False').lower() == 'true'
    EMAIL_SMTP_SERVER = os.getenv('EMAIL_SMTP_SERVER', 'smtp.gmail.com')
    EMAIL_SMTP_PORT = int(os.getenv('EMAIL_SMTP_PORT', 587))
    EMAIL_USERNAME = os.getenv('EMAIL_USERNAME', '')
    EMAIL_PASSWORD = os.getenv('EMAIL_PASSWORD', '')
    ALERT_RECIPIENTS = os.getenv('ALERT_RECIPIENTS', '').split(',')
    
    # Logging settings
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
    LOG_FILE = os.getenv('LOG_FILE', 'threat_detection.log')
    MAX_LOG_SIZE = int(os.getenv('MAX_LOG_SIZE', 10485760))  # 10MB
    
    # Data storage
    DATA_DIR = os.getenv('DATA_DIR', 'data')
    MODEL_DIR = os.getenv('MODEL_DIR', 'models')
    
    # Threat detection rules
    SUSPICIOUS_PORTS = [22, 23, 135, 139, 445, 1433, 3389, 5432, 5900]
    BLOCKED_IPS = []  # Add known malicious IPs
    MAX_CONNECTIONS_PER_IP = int(os.getenv('MAX_CONNECTIONS_PER_IP', 100))
    
    @classmethod
    def create_directories(cls):
        """Create necessary directories if they don't exist"""
        os.makedirs(cls.DATA_DIR, exist_ok=True)
        os.makedirs(cls.MODEL_DIR, exist_ok=True)
