import numpy as np
import pandas as pd
from collections import defaultdict, deque
from datetime import datetime, timedelta
import threading
import time
import logging
from scipy import stats
from config import Config

class AnomalyDetector:
    def __init__(self):
        self.config = Config()
        self.logger = logging.getLogger(__name__)
        
        # Time-based analysis windows
        self.time_windows = {
            '1min': deque(maxlen=60),
            '5min': deque(maxlen=300),
            '15min': deque(maxlen=900),
            '1hour': deque(maxlen=3600)
        }
        
        # Traffic pattern tracking
        self.traffic_patterns = {
            'packet_rates': deque(maxlen=1000),
            'byte_rates': deque(maxlen=1000),
            'connection_rates': deque(maxlen=1000),
            'protocol_distribution': deque(maxlen=100),
            'port_usage': deque(maxlen=100)
        }
        
        # Baseline statistics
        self.baselines = {
            'packet_rate_mean': 0,
            'packet_rate_std': 0,
            'byte_rate_mean': 0,
            'byte_rate_std': 0,
            'connection_rate_mean': 0,
            'connection_rate_std': 0
        }
        
        # Anomaly detection parameters
        self.z_score_threshold = 3.0
        self.percentile_threshold = 95
        
        # Connection tracking
        self.active_connections = defaultdict(set)
        self.connection_history = deque(maxlen=10000)
        
        # Port scan detection
        self.port_scan_tracker = defaultdict(lambda: {'ports': set(), 'timestamp': datetime.now()})
        self.port_scan_threshold = 10  # Number of different ports accessed
        
        # DDoS detection
        self.ddos_tracker = defaultdict(lambda: {'count': 0, 'timestamp': datetime.now()})
        self.ddos_threshold = 100  # Connections per minute
        
        # Behavioral analysis
        self.user_behavior = defaultdict(lambda: {
            'typical_hours': set(),
            'typical_protocols': set(),
            'typical_destinations': set(),
            'activity_pattern': deque(maxlen=168)  # One week of hourly data
        })
        
        # Start background analysis
        self.is_running = True
        self.analysis_thread = threading.Thread(target=self._background_analysis, daemon=True)
        self.analysis_thread.start()
    
    def update_baselines(self):
        """Update baseline statistics for anomaly detection"""
        try:
            if len(self.traffic_patterns['packet_rates']) > 10:
                packet_rates = list(self.traffic_patterns['packet_rates'])
                self.baselines['packet_rate_mean'] = np.mean(packet_rates)
                self.baselines['packet_rate_std'] = np.std(packet_rates)
            
            if len(self.traffic_patterns['byte_rates']) > 10:
                byte_rates = list(self.traffic_patterns['byte_rates'])
                self.baselines['byte_rate_mean'] = np.mean(byte_rates)
                self.baselines['byte_rate_std'] = np.std(byte_rates)
            
            if len(self.traffic_patterns['connection_rates']) > 10:
                conn_rates = list(self.traffic_patterns['connection_rates'])
                self.baselines['connection_rate_mean'] = np.mean(conn_rates)
                self.baselines['connection_rate_std'] = np.std(conn_rates)
                
        except Exception as e:
            self.logger.error(f"Error updating baselines: {e}")
    
    def detect_statistical_anomalies(self, current_metrics):
        """Detect anomalies using statistical methods"""
        anomalies = []
        
        try:
            # Z-score based detection
            packet_rate = current_metrics.get('packet_rate', 0)
            if self.baselines['packet_rate_std'] > 0:
                z_score = abs(packet_rate - self.baselines['packet_rate_mean']) / self.baselines['packet_rate_std']
                if z_score > self.z_score_threshold:
                    anomalies.append({
                        'type': 'statistical_anomaly',
                        'subtype': 'packet_rate',
                        'severity': 'high' if z_score > 5 else 'medium',
                        'value': packet_rate,
                        'z_score': z_score,
                        'description': f"Unusual packet rate: {packet_rate:.2f} (Z-score: {z_score:.2f})"
                    })
            
            # Percentile-based detection
            if len(self.traffic_patterns['byte_rates']) > 20:
                byte_rate = current_metrics.get('byte_rate', 0)
                percentile = stats.percentileofscore(list(self.traffic_patterns['byte_rates']), byte_rate)
                
                if percentile > self.percentile_threshold or percentile < (100 - self.percentile_threshold):
                    anomalies.append({
                        'type': 'statistical_anomaly',
                        'subtype': 'byte_rate',
                        'severity': 'high' if percentile > 99 or percentile < 1 else 'medium',
                        'value': byte_rate,
                        'percentile': percentile,
                        'description': f"Unusual byte rate: {byte_rate:.2f} (Percentile: {percentile:.1f})"
                    })
                    
        except Exception as e:
            self.logger.error(f"Error in statistical anomaly detection: {e}")
        
        return anomalies
    
    def detect_port_scan(self, packet_data):
        """Detect port scanning attempts"""
        anomalies = []
        
        try:
            src_ip = packet_data.get('src_ip', '')
            dst_port = packet_data.get('dst_port', 0)
            
            if src_ip and dst_port:
                # Update port scan tracker
                self.port_scan_tracker[src_ip]['ports'].add(dst_port)
                self.port_scan_tracker[src_ip]['timestamp'] = datetime.now()
                
                # Check if threshold exceeded
                unique_ports = len(self.port_scan_tracker[src_ip]['ports'])
                if unique_ports >= self.port_scan_threshold:
                    time_window = datetime.now() - timedelta(minutes=5)
                    if self.port_scan_tracker[src_ip]['timestamp'] > time_window:
                        anomalies.append({
                            'type': 'port_scan',
                            'severity': 'high',
                            'src_ip': src_ip,
                            'port_count': unique_ports,
                            'ports': list(self.port_scan_tracker[src_ip]['ports']),
                            'description': f"Port scan detected from {src_ip}: {unique_ports} ports accessed"
                        })
                        
                        # Reset tracker after detection
                        self.port_scan_tracker[src_ip]['ports'].clear()
                        
        except Exception as e:
            self.logger.error(f"Error in port scan detection: {e}")
        
        return anomalies
    
    def detect_ddos(self, packet_data):
        """Detect DDoS attacks"""
        anomalies = []
        
        try:
            src_ip = packet_data.get('src_ip', '')
            dst_ip = packet_data.get('dst_ip', '')
            
            if src_ip:
                # Track connections per source IP
                current_time = datetime.now()
                self.ddos_tracker[src_ip]['count'] += 1
                
                # Check if within time window
                time_window = current_time - timedelta(minutes=1)
                if self.ddos_tracker[src_ip]['timestamp'] < time_window:
                    # Reset counter if outside window
                    self.ddos_tracker[src_ip]['count'] = 1
                    self.ddos_tracker[src_ip]['timestamp'] = current_time
                
                # Check threshold
                if self.ddos_tracker[src_ip]['count'] > self.ddos_threshold:
                    anomalies.append({
                        'type': 'ddos_attack',
                        'severity': 'critical',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'connection_count': self.ddos_tracker[src_ip]['count'],
                        'description': f"Potential DDoS attack from {src_ip}: {self.ddos_tracker[src_ip]['count']} connections/min"
                    })
                    
        except Exception as e:
            self.logger.error(f"Error in DDoS detection: {e}")
        
        return anomalies
    
    def detect_behavioral_anomalies(self, packet_data):
        """Detect behavioral anomalies based on user patterns"""
        anomalies = []
        
        try:
            src_ip = packet_data.get('src_ip', '')
            protocol = packet_data.get('protocol', '')
            dst_ip = packet_data.get('dst_ip', '')
            timestamp = packet_data.get('timestamp', datetime.now())
            
            if src_ip and isinstance(timestamp, datetime):
                user_profile = self.user_behavior[src_ip]
                current_hour = timestamp.hour
                
                # Update user profile
                user_profile['typical_hours'].add(current_hour)
                user_profile['typical_protocols'].add(protocol)
                user_profile['typical_destinations'].add(dst_ip)
                
                # Check for unusual activity time
                if len(user_profile['typical_hours']) > 10:
                    hour_frequency = sum(1 for h in user_profile['activity_pattern'] if h == current_hour)
                    if hour_frequency == 0 and len(user_profile['activity_pattern']) > 50:
                        anomalies.append({
                            'type': 'behavioral_anomaly',
                            'subtype': 'unusual_time',
                            'severity': 'medium',
                            'src_ip': src_ip,
                            'hour': current_hour,
                            'description': f"Unusual activity time for {src_ip}: {current_hour}:00"
                        })
                
                # Check for unusual protocol
                if protocol and len(user_profile['typical_protocols']) > 5:
                    if protocol not in user_profile['typical_protocols']:
                        anomalies.append({
                            'type': 'behavioral_anomaly',
                            'subtype': 'unusual_protocol',
                            'severity': 'low',
                            'src_ip': src_ip,
                            'protocol': protocol,
                            'description': f"Unusual protocol for {src_ip}: {protocol}"
                        })
                
                # Update activity pattern
                user_profile['activity_pattern'].append(current_hour)
                
        except Exception as e:
            self.logger.error(f"Error in behavioral anomaly detection: {e}")
        
        return anomalies
    
    def detect_protocol_anomalies(self, packet_data):
        """Detect protocol-specific anomalies"""
        anomalies = []
        
        try:
            protocol = packet_data.get('protocol', '')
            packet_size = packet_data.get('packet_size', 0)
            payload_size = packet_data.get('payload_size', 0)
            src_port = packet_data.get('src_port', 0)
            dst_port = packet_data.get('dst_port', 0)
            
            # TCP-specific anomalies
            if protocol == 'TCP':
                # Unusually large TCP packets
                if packet_size > 1500:
                    anomalies.append({
                        'type': 'protocol_anomaly',
                        'subtype': 'large_tcp_packet',
                        'severity': 'medium',
                        'packet_size': packet_size,
                        'description': f"Unusually large TCP packet: {packet_size} bytes"
                    })
                
                # TCP on unusual ports
                if dst_port > 49152:  # Dynamic/private ports
                    anomalies.append({
                        'type': 'protocol_anomaly',
                        'subtype': 'tcp_high_port',
                        'severity': 'low',
                        'dst_port': dst_port,
                        'description': f"TCP traffic on high port: {dst_port}"
                    })
            
            # UDP-specific anomalies
            elif protocol == 'UDP':
                # Large UDP packets (potential amplification attack)
                if packet_size > 1000:
                    anomalies.append({
                        'type': 'protocol_anomaly',
                        'subtype': 'large_udp_packet',
                        'severity': 'high',
                        'packet_size': packet_size,
                        'description': f"Large UDP packet (potential amplification): {packet_size} bytes"
                    })
            
            # ICMP anomalies
            elif protocol == 'ICMP':
                # Large ICMP packets
                if packet_size > 100:
                    anomalies.append({
                        'type': 'protocol_anomaly',
                        'subtype': 'large_icmp_packet',
                        'severity': 'medium',
                        'packet_size': packet_size,
                        'description': f"Large ICMP packet: {packet_size} bytes"
                    })
                    
        except Exception as e:
            self.logger.error(f"Error in protocol anomaly detection: {e}")
        
        return anomalies
    
    def analyze_packet(self, packet_data):
        """Comprehensive anomaly analysis of a packet"""
        all_anomalies = []
        
        try:
            # Update traffic patterns
            self._update_traffic_patterns(packet_data)
            
            # Run different anomaly detection methods
            all_anomalies.extend(self.detect_port_scan(packet_data))
            all_anomalies.extend(self.detect_ddos(packet_data))
            all_anomalies.extend(self.detect_behavioral_anomalies(packet_data))
            all_anomalies.extend(self.detect_protocol_anomalies(packet_data))
            
            # Add timestamp to all anomalies
            for anomaly in all_anomalies:
                anomaly['timestamp'] = datetime.now()
                anomaly['packet_data'] = packet_data
                
        except Exception as e:
            self.logger.error(f"Error in packet analysis: {e}")
        
        return all_anomalies
    
    def _update_traffic_patterns(self, packet_data):
        """Update traffic pattern tracking"""
        try:
            current_time = datetime.now()
            
            # Update time windows
            for window in self.time_windows.values():
                window.append(current_time)
            
            # Calculate current rates
            packet_rate = len([t for t in self.time_windows['1min'] 
                             if current_time - t < timedelta(seconds=60)])
            byte_rate = packet_data.get('packet_size', 0)
            
            # Update pattern tracking
            self.traffic_patterns['packet_rates'].append(packet_rate)
            self.traffic_patterns['byte_rates'].append(byte_rate)
            
        except Exception as e:
            self.logger.error(f"Error updating traffic patterns: {e}")
    
    def _background_analysis(self):
        """Background thread for periodic analysis"""
        while self.is_running:
            try:
                # Update baselines every 5 minutes
                self.update_baselines()
                
                # Clean old data every hour
                self._cleanup_old_data()
                
                time.sleep(300)  # 5 minutes
                
            except Exception as e:
                self.logger.error(f"Error in background analysis: {e}")
                time.sleep(60)
    
    def _cleanup_old_data(self):
        """Clean up old tracking data"""
        try:
            current_time = datetime.now()
            cleanup_threshold = current_time - timedelta(hours=1)
            
            # Clean port scan tracker
            expired_ips = [ip for ip, data in self.port_scan_tracker.items() 
                          if data['timestamp'] < cleanup_threshold]
            for ip in expired_ips:
                del self.port_scan_tracker[ip]
            
            # Clean DDoS tracker
            expired_ips = [ip for ip, data in self.ddos_tracker.items() 
                          if data['timestamp'] < cleanup_threshold]
            for ip in expired_ips:
                del self.ddos_tracker[ip]
                
        except Exception as e:
            self.logger.error(f"Error in cleanup: {e}")
    
    def get_anomaly_summary(self):
        """Get summary of current anomaly detection state"""
        return {
            'active_trackers': {
                'port_scan_ips': len(self.port_scan_tracker),
                'ddos_tracked_ips': len(self.ddos_tracker),
                'behavioral_profiles': len(self.user_behavior)
            },
            'baselines': self.baselines,
            'thresholds': {
                'z_score': self.z_score_threshold,
                'percentile': self.percentile_threshold,
                'port_scan': self.port_scan_threshold,
                'ddos': self.ddos_threshold
            }
        }
    
    def stop(self):
        """Stop the anomaly detector"""
        self.is_running = False
        if self.analysis_thread.is_alive():
            self.analysis_thread.join(timeout=5)
