#!/usr/bin/env python3
"""
AI-Driven Threat Detection System
Main application entry point

This system provides comprehensive network security monitoring using:
- Real-time network traffic analysis
- Machine learning-based threat detection
- Anomaly detection algorithms
- Interactive web dashboard
- Automated alert system
"""

import sys
import os
import logging
import threading
import time
import signal
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from network_analyzer import NetworkAnalyzer
from threat_detector import ThreatDetector
from anomaly_detector import AnomalyDetector
from alert_system import AlertSystem, create_threat_alert, create_anomaly_alert
from dashboard import ThreatDetectionDashboard

class ThreatDetectionSystem:
    def __init__(self):
        self.config = Config()
        self.config.create_directories()
        
        # Setup logging
        self.setup_logging()
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.logger.info("Initializing AI Threat Detection System...")
        
        self.network_analyzer = NetworkAnalyzer()
        self.threat_detector = ThreatDetector()
        self.anomaly_detector = AnomalyDetector()
        self.alert_system = AlertSystem()
        
        # Initialize dashboard
        self.dashboard = ThreatDetectionDashboard(
            self.network_analyzer,
            self.threat_detector,
            self.anomaly_detector,
            self.alert_system
        )
        
        # System state
        self.is_running = False
        self.analysis_thread = None
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        self.logger.info("System initialization completed")
    
    def setup_logging(self):
        """Setup comprehensive logging system"""
        # Create logs directory
        os.makedirs('logs', exist_ok=True)
        
        # Configure root logger
        logging.basicConfig(
            level=getattr(logging, self.config.LOG_LEVEL),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.config.LOG_FILE),
                logging.StreamHandler(sys.stdout)
            ]
        )
        
        # Suppress some verbose loggers
        logging.getLogger('scapy').setLevel(logging.WARNING)
        logging.getLogger('matplotlib').setLevel(logging.WARNING)
        logging.getLogger('werkzeug').setLevel(logging.WARNING)
    
    def signal_handler(self, signum, frame):
        """Handle system signals for graceful shutdown"""
        self.logger.info(f"Received signal {signum}, shutting down...")
        self.stop()
        sys.exit(0)
    
    def start_monitoring(self):
        """Start the threat detection monitoring"""
        if self.is_running:
            self.logger.warning("System is already running")
            return
        
        self.logger.info("Starting threat detection system...")
        self.is_running = True
        
        # Train ML models if needed
        self.logger.info("Initializing ML models...")
        model_info = self.threat_detector.get_model_info()
        if not model_info['isolation_forest_loaded'] or not model_info['random_forest_loaded']:
            self.logger.info("Training initial ML models...")
            self.threat_detector.train_models()
        
        # Start network monitoring
        self.logger.info("Starting network monitoring...")
        self.network_analyzer.start_monitoring()
        
        # Start analysis thread
        self.analysis_thread = threading.Thread(target=self.analysis_loop, daemon=True)
        self.analysis_thread.start()
        
        # Create startup alert
        self.alert_system.create_alert(
            alert_type='system_startup',
            severity='low',
            title='System Started',
            description='AI Threat Detection System has started monitoring',
            details={'timestamp': datetime.now().isoformat()}
        )
        
        self.logger.info("Threat detection system started successfully")
    
    def analysis_loop(self):
        """Main analysis loop for processing network data"""
        self.logger.info("Starting analysis loop...")
        
        while self.is_running:
            try:
                # Get recent packets
                recent_packets = self.network_analyzer.get_recent_packets(50)
                
                if not recent_packets:
                    time.sleep(1)
                    continue
                
                # Process each packet
                for packet_data in recent_packets[-10:]:  # Process last 10 packets
                    try:
                        # Threat detection
                        threat_result = self.threat_detector.predict_threat(packet_data)
                        
                        if threat_result['is_threat'] and threat_result['confidence'] > self.config.THREAT_CONFIDENCE_THRESHOLD:
                            create_threat_alert(self.alert_system, {
                                **threat_result,
                                'packet_data': packet_data
                            })
                            
                            # Update training data
                            self.threat_detector.update_training_data(packet_data, True)
                        
                        # Anomaly detection
                        anomalies = self.anomaly_detector.analyze_packet(packet_data)
                        
                        for anomaly in anomalies:
                            create_anomaly_alert(self.alert_system, anomaly)
                        
                        # Log suspicious activity
                        if packet_data.get('is_suspicious', False):
                            self.logger.warning(f"Suspicious packet detected: {packet_data}")
                    
                    except Exception as e:
                        self.logger.error(f"Error processing packet: {e}")
                
                # Sleep between analysis cycles
                time.sleep(2)
                
            except Exception as e:
                self.logger.error(f"Error in analysis loop: {e}")
                time.sleep(5)
        
        self.logger.info("Analysis loop stopped")
    
    def stop_monitoring(self):
        """Stop the threat detection monitoring"""
        if not self.is_running:
            self.logger.warning("System is not running")
            return
        
        self.logger.info("Stopping threat detection system...")
        self.is_running = False
        
        # Stop network monitoring
        self.network_analyzer.stop_monitoring()
        
        # Stop anomaly detector
        self.anomaly_detector.stop()
        
        # Wait for analysis thread to finish
        if self.analysis_thread and self.analysis_thread.is_alive():
            self.analysis_thread.join(timeout=10)
        
        # Create shutdown alert
        self.alert_system.create_alert(
            alert_type='system_shutdown',
            severity='low',
            title='System Stopped',
            description='AI Threat Detection System has stopped monitoring',
            details={'timestamp': datetime.now().isoformat()}
        )
        
        self.logger.info("Threat detection system stopped")
    
    def run_dashboard(self):
        """Run the web dashboard"""
        self.logger.info(f"Starting dashboard on {self.config.DASHBOARD_HOST}:{self.config.DASHBOARD_PORT}")
        
        try:
            self.dashboard.run(
                debug=self.config.DASHBOARD_DEBUG,
                host=self.config.DASHBOARD_HOST,
                port=self.config.DASHBOARD_PORT
            )
        except Exception as e:
            self.logger.error(f"Error running dashboard: {e}")
    
    def run(self):
        """Run the complete threat detection system"""
        try:
            # Start monitoring
            self.start_monitoring()
            
            # Display system information
            self.display_system_info()
            
            # Run dashboard (this will block)
            self.run_dashboard()
            
        except KeyboardInterrupt:
            self.logger.info("Received keyboard interrupt")
        except Exception as e:
            self.logger.error(f"Unexpected error: {e}")
        finally:
            self.stop()
    
    def display_system_info(self):
        """Display system information and status"""
        print("\n" + "="*60)
        print("🛡️  AI THREAT DETECTION SYSTEM")
        print("="*60)
        print(f"📊 Dashboard: http://{self.config.DASHBOARD_HOST}:{self.config.DASHBOARD_PORT}")
        print(f"📝 Logs: {self.config.LOG_FILE}")
        print(f"🔧 Config: {self.config.__class__.__name__}")
        print("="*60)
        
        # Display network interfaces
        interfaces = self.network_analyzer.get_network_interfaces()
        if interfaces:
            print("🌐 Available Network Interfaces:")
            for interface in interfaces[:3]:  # Show first 3
                print(f"   • {interface['name']}: {interface['ip']}")
        
        print("\n🚀 System Status: ACTIVE")
        print("📡 Network Monitoring: ENABLED")
        print("🤖 ML Threat Detection: ENABLED")
        print("🔍 Anomaly Detection: ENABLED")
        print("🚨 Alert System: ENABLED")
        print("\nPress Ctrl+C to stop the system")
        print("="*60 + "\n")
    
    def stop(self):
        """Stop all system components"""
        self.stop_monitoring()
        
        # Stop dashboard
        if hasattr(self, 'dashboard'):
            self.dashboard.stop()
        
        self.logger.info("System shutdown completed")

def main():
    """Main entry point"""
    print("🛡️ AI Threat Detection System")
    print("Initializing system components...")
    
    try:
        # Create and run the system
        system = ThreatDetectionSystem()
        system.run()
        
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        logging.error(f"Fatal error in main: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
