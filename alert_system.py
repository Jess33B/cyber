import smtplib
import logging
import json
import os
from datetime import datetime, timedelta
from email.mime.text import MimeText
from email.mime.multipart import MimeMultipart
from collections import deque
import threading
import time
from config import Config
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

class AlertSystem:
    def __init__(self):
        self.config = Config()
        self.logger = logging.getLogger(__name__)
        self.console = Console()
        
        # Alert storage
        self.alert_history = deque(maxlen=1000)
        self.active_alerts = {}
        
        # Alert counters
        self.alert_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }
        
        # Rate limiting
        self.rate_limits = {
            'email': timedelta(minutes=5),  # Max one email per 5 minutes per alert type
            'console': timedelta(seconds=1)  # Max one console alert per second
        }
        self.last_alerts = {}
        
        # Setup logging
        self.setup_logging()
        
    def setup_logging(self):
        """Setup comprehensive logging system"""
        # Create logs directory
        os.makedirs('logs', exist_ok=True)
        
        # Main logger configuration
        logging.basicConfig(
            level=getattr(logging, self.config.LOG_LEVEL),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.config.LOG_FILE),
                logging.StreamHandler()
            ]
        )
        
        # Security events logger
        self.security_logger = logging.getLogger('security')
        security_handler = logging.FileHandler('logs/security_events.log')
        security_handler.setFormatter(
            logging.Formatter('%(asctime)s - SECURITY - %(levelname)s - %(message)s')
        )
        self.security_logger.addHandler(security_handler)
        
        # Threat detection logger
        self.threat_logger = logging.getLogger('threats')
        threat_handler = logging.FileHandler('logs/threat_detection.log')
        threat_handler.setFormatter(
            logging.Formatter('%(asctime)s - THREAT - %(levelname)s - %(message)s')
        )
        self.threat_logger.addHandler(threat_handler)
        
        # Network activity logger
        self.network_logger = logging.getLogger('network')
        network_handler = logging.FileHandler('logs/network_activity.log')
        network_handler.setFormatter(
            logging.Formatter('%(asctime)s - NETWORK - %(levelname)s - %(message)s')
        )
        self.network_logger.addHandler(network_handler)
    
    def create_alert(self, alert_type, severity, title, description, details=None):
        """Create a new security alert"""
        alert = {
            'id': f"{alert_type}_{int(time.time())}",
            'type': alert_type,
            'severity': severity,
            'title': title,
            'description': description,
            'details': details or {},
            'timestamp': datetime.now(),
            'acknowledged': False,
            'resolved': False
        }
        
        # Add to history
        self.alert_history.append(alert)
        
        # Update counters
        if severity in self.alert_counts:
            self.alert_counts[severity] += 1
        
        # Store as active alert
        self.active_alerts[alert['id']] = alert
        
        # Process alert
        self.process_alert(alert)
        
        return alert
    
    def process_alert(self, alert):
        """Process and distribute alert through various channels"""
        try:
            # Log the alert
            self.log_alert(alert)
            
            # Console notification
            self.send_console_alert(alert)
            
            # Email notification (if enabled and not rate limited)
            if self.config.ENABLE_EMAIL_ALERTS:
                self.send_email_alert(alert)
            
            # Store alert details
            self.store_alert_details(alert)
            
        except Exception as e:
            self.logger.error(f"Error processing alert: {e}")
    
    def log_alert(self, alert):
        """Log alert to appropriate log files"""
        alert_message = f"{alert['severity'].upper()}: {alert['title']} - {alert['description']}"
        
        # Log to main logger
        if alert['severity'] == 'critical':
            self.logger.critical(alert_message)
        elif alert['severity'] == 'high':
            self.logger.error(alert_message)
        elif alert['severity'] == 'medium':
            self.logger.warning(alert_message)
        else:
            self.logger.info(alert_message)
        
        # Log to specific loggers based on alert type
        if alert['type'] in ['threat_detected', 'malware_detected']:
            self.threat_logger.error(alert_message)
        elif alert['type'] in ['port_scan', 'ddos_attack', 'suspicious_activity']:
            self.security_logger.warning(alert_message)
        elif alert['type'] in ['network_anomaly', 'traffic_spike']:
            self.network_logger.info(alert_message)
    
    def send_console_alert(self, alert):
        """Send alert to console with rich formatting"""
        if not self.is_rate_limited('console', alert['type']):
            try:
                # Color coding based on severity
                color_map = {
                    'critical': 'red',
                    'high': 'orange3',
                    'medium': 'yellow',
                    'low': 'blue'
                }
                
                color = color_map.get(alert['severity'], 'white')
                
                # Create alert panel
                alert_text = Text()
                alert_text.append(f"🚨 {alert['title']}\n", style=f"bold {color}")
                alert_text.append(f"{alert['description']}\n", style=color)
                alert_text.append(f"Time: {alert['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}\n", style="dim")
                
                if alert['details']:
                    alert_text.append("Details:\n", style="bold")
                    for key, value in alert['details'].items():
                        alert_text.append(f"  {key}: {value}\n", style="dim")
                
                panel = Panel(
                    alert_text,
                    title=f"[{color}]{alert['severity'].upper()} ALERT[/{color}]",
                    border_style=color
                )
                
                self.console.print(panel)
                
                # Update rate limit
                self.update_rate_limit('console', alert['type'])
                
            except Exception as e:
                self.logger.error(f"Error sending console alert: {e}")
    
    def send_email_alert(self, alert):
        """Send email alert if configured and not rate limited"""
        if not self.is_rate_limited('email', alert['type']):
            try:
                if not all([self.config.EMAIL_USERNAME, self.config.EMAIL_PASSWORD, 
                           self.config.ALERT_RECIPIENTS]):
                    return
                
                # Create email message
                msg = MimeMultipart()
                msg['From'] = self.config.EMAIL_USERNAME
                msg['To'] = ', '.join(self.config.ALERT_RECIPIENTS)
                msg['Subject'] = f"[SECURITY ALERT] {alert['severity'].upper()}: {alert['title']}"
                
                # Email body
                body = f"""
Security Alert Notification

Severity: {alert['severity'].upper()}
Type: {alert['type']}
Title: {alert['title']}
Description: {alert['description']}
Timestamp: {alert['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}

Details:
"""
                
                if alert['details']:
                    for key, value in alert['details'].items():
                        body += f"  {key}: {value}\n"
                
                body += f"""

Alert ID: {alert['id']}

This is an automated security alert from the AI Threat Detection System.
Please investigate this alert promptly.
"""
                
                msg.attach(MimeText(body, 'plain'))
                
                # Send email
                server = smtplib.SMTP(self.config.EMAIL_SMTP_SERVER, self.config.EMAIL_SMTP_PORT)
                server.starttls()
                server.login(self.config.EMAIL_USERNAME, self.config.EMAIL_PASSWORD)
                text = msg.as_string()
                server.sendmail(self.config.EMAIL_USERNAME, self.config.ALERT_RECIPIENTS, text)
                server.quit()
                
                self.logger.info(f"Email alert sent for: {alert['title']}")
                
                # Update rate limit
                self.update_rate_limit('email', alert['type'])
                
            except Exception as e:
                self.logger.error(f"Error sending email alert: {e}")
    
    def store_alert_details(self, alert):
        """Store detailed alert information to file"""
        try:
            # Create alerts directory
            os.makedirs('alerts', exist_ok=True)
            
            # Store alert as JSON
            alert_file = f"alerts/alert_{alert['id']}.json"
            
            # Convert datetime to string for JSON serialization
            alert_copy = alert.copy()
            alert_copy['timestamp'] = alert_copy['timestamp'].isoformat()
            
            with open(alert_file, 'w') as f:
                json.dump(alert_copy, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Error storing alert details: {e}")
    
    def is_rate_limited(self, channel, alert_type):
        """Check if alert type is rate limited for given channel"""
        key = f"{channel}_{alert_type}"
        if key in self.last_alerts:
            time_diff = datetime.now() - self.last_alerts[key]
            return time_diff < self.rate_limits[channel]
        return False
    
    def update_rate_limit(self, channel, alert_type):
        """Update rate limit timestamp"""
        key = f"{channel}_{alert_type}"
        self.last_alerts[key] = datetime.now()
    
    def acknowledge_alert(self, alert_id):
        """Acknowledge an alert"""
        if alert_id in self.active_alerts:
            self.active_alerts[alert_id]['acknowledged'] = True
            self.logger.info(f"Alert acknowledged: {alert_id}")
            return True
        return False
    
    def resolve_alert(self, alert_id):
        """Resolve an alert"""
        if alert_id in self.active_alerts:
            self.active_alerts[alert_id]['resolved'] = True
            self.logger.info(f"Alert resolved: {alert_id}")
            return True
        return False
    
    def get_active_alerts(self, severity_filter=None):
        """Get list of active (unresolved) alerts"""
        active = [alert for alert in self.active_alerts.values() 
                 if not alert['resolved']]
        
        if severity_filter:
            active = [alert for alert in active 
                     if alert['severity'] == severity_filter]
        
        return sorted(active, key=lambda x: x['timestamp'], reverse=True)
    
    def get_alert_summary(self):
        """Get summary of alert statistics"""
        active_count = len([a for a in self.active_alerts.values() if not a['resolved']])
        acknowledged_count = len([a for a in self.active_alerts.values() 
                                if a['acknowledged'] and not a['resolved']])
        
        return {
            'total_alerts': len(self.alert_history),
            'active_alerts': active_count,
            'acknowledged_alerts': acknowledged_count,
            'alert_counts': self.alert_counts.copy(),
            'recent_alerts': len([a for a in self.alert_history 
                                if datetime.now() - a['timestamp'] < timedelta(hours=1)])
        }
    
    def display_alert_dashboard(self):
        """Display a rich console dashboard of current alerts"""
        try:
            # Create alerts table
            table = Table(title="Active Security Alerts")
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Severity", style="bold")
            table.add_column("Type", style="magenta")
            table.add_column("Title", style="green")
            table.add_column("Time", style="blue")
            table.add_column("Status", style="yellow")
            
            active_alerts = self.get_active_alerts()
            
            for alert in active_alerts[:10]:  # Show last 10 alerts
                severity_style = {
                    'critical': 'bold red',
                    'high': 'bold orange3',
                    'medium': 'bold yellow',
                    'low': 'bold blue'
                }.get(alert['severity'], 'white')
                
                status = "🔔 New"
                if alert['acknowledged']:
                    status = "👁️ Acknowledged"
                
                table.add_row(
                    alert['id'][:8],
                    f"[{severity_style}]{alert['severity'].upper()}[/{severity_style}]",
                    alert['type'],
                    alert['title'][:30],
                    alert['timestamp'].strftime('%H:%M:%S'),
                    status
                )
            
            self.console.print(table)
            
            # Display summary
            summary = self.get_alert_summary()
            summary_text = f"""
Active: {summary['active_alerts']} | 
Critical: {summary['alert_counts']['critical']} | 
High: {summary['alert_counts']['high']} | 
Medium: {summary['alert_counts']['medium']} | 
Low: {summary['alert_counts']['low']}
"""
            
            summary_panel = Panel(
                summary_text,
                title="Alert Summary",
                border_style="green"
            )
            
            self.console.print(summary_panel)
            
        except Exception as e:
            self.logger.error(f"Error displaying alert dashboard: {e}")
    
    def cleanup_old_alerts(self, days=7):
        """Clean up alerts older than specified days"""
        try:
            cutoff_date = datetime.now() - timedelta(days=days)
            
            # Remove from active alerts
            expired_ids = [alert_id for alert_id, alert in self.active_alerts.items()
                          if alert['timestamp'] < cutoff_date and alert['resolved']]
            
            for alert_id in expired_ids:
                del self.active_alerts[alert_id]
            
            self.logger.info(f"Cleaned up {len(expired_ids)} old alerts")
            
        except Exception as e:
            self.logger.error(f"Error cleaning up alerts: {e}")

# Convenience functions for creating specific alert types
def create_threat_alert(alert_system, threat_data):
    """Create a threat detection alert"""
    return alert_system.create_alert(
        alert_type='threat_detected',
        severity='high',
        title='Threat Detected',
        description=f"ML model detected potential threat with {threat_data.get('confidence', 0):.2f} confidence",
        details=threat_data
    )

def create_anomaly_alert(alert_system, anomaly_data):
    """Create an anomaly detection alert"""
    severity_map = {
        'critical': 'critical',
        'high': 'high',
        'medium': 'medium',
        'low': 'low'
    }
    
    return alert_system.create_alert(
        alert_type=anomaly_data.get('type', 'anomaly'),
        severity=severity_map.get(anomaly_data.get('severity', 'medium'), 'medium'),
        title=f"Anomaly Detected: {anomaly_data.get('subtype', 'Unknown')}",
        description=anomaly_data.get('description', 'Anomalous activity detected'),
        details=anomaly_data
    )

def create_network_alert(alert_system, network_data):
    """Create a network-related alert"""
    return alert_system.create_alert(
        alert_type='network_anomaly',
        severity='medium',
        title='Network Anomaly',
        description=f"Unusual network activity detected",
        details=network_data
    )
