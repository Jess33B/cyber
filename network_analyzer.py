import scapy.all as scapy
import pandas as pd
import numpy as np
import threading
import time
import psutil
from collections import defaultdict, deque
from datetime import datetime, timedelta
import logging
from config import Config

class NetworkAnalyzer:
    def __init__(self):
        self.config = Config()
        self.packet_buffer = deque(maxlen=10000)
        self.connection_tracker = defaultdict(int)
        self.traffic_stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'suspicious_packets': 0
        }
        self.is_monitoring = False
        self.monitor_thread = None
        self.logger = logging.getLogger(__name__)
        
    def get_network_interfaces(self):
        """Get available network interfaces"""
        try:
            interfaces = []
            for interface_name, interface_addresses in psutil.net_if_addrs().items():
                for address in interface_addresses:
                    if address.family == 2:  # IPv4
                        interfaces.append({
                            'name': interface_name,
                            'ip': address.address,
                            'netmask': address.netmask
                        })
            return interfaces
        except Exception as e:
            self.logger.error(f"Error getting network interfaces: {e}")
            return []
    
    def select_interface(self):
        """Automatically select the best network interface"""
        interfaces = self.get_network_interfaces()
        if not interfaces:
            return None
            
        # Prefer non-loopback interfaces
        for interface in interfaces:
            if not interface['ip'].startswith('127.'):
                return interface['name']
        
        # Fallback to first available interface
        return interfaces[0]['name'] if interfaces else None
    
    def extract_packet_features(self, packet):
        """Extract features from a network packet"""
        features = {
            'timestamp': datetime.now(),
            'src_ip': '',
            'dst_ip': '',
            'src_port': 0,
            'dst_port': 0,
            'protocol': '',
            'packet_size': len(packet),
            'flags': '',
            'payload_size': 0,
            'is_suspicious': False
        }
        
        try:
            # IP layer analysis
            if packet.haslayer(scapy.IP):
                ip_layer = packet[scapy.IP]
                features['src_ip'] = ip_layer.src
                features['dst_ip'] = ip_layer.dst
                features['protocol'] = ip_layer.proto
                
                # TCP analysis
                if packet.haslayer(scapy.TCP):
                    tcp_layer = packet[scapy.TCP]
                    features['src_port'] = tcp_layer.sport
                    features['dst_port'] = tcp_layer.dport
                    features['flags'] = str(tcp_layer.flags)
                    features['protocol'] = 'TCP'
                    
                    # Check for suspicious ports
                    if (tcp_layer.dport in self.config.SUSPICIOUS_PORTS or 
                        tcp_layer.sport in self.config.SUSPICIOUS_PORTS):
                        features['is_suspicious'] = True
                
                # UDP analysis
                elif packet.haslayer(scapy.UDP):
                    udp_layer = packet[scapy.UDP]
                    features['src_port'] = udp_layer.sport
                    features['dst_port'] = udp_layer.dport
                    features['protocol'] = 'UDP'
                
                # ICMP analysis
                elif packet.haslayer(scapy.ICMP):
                    features['protocol'] = 'ICMP'
                
                # Calculate payload size
                if packet.haslayer(scapy.Raw):
                    features['payload_size'] = len(packet[scapy.Raw].load)
                
                # Check for blocked IPs
                if (features['src_ip'] in self.config.BLOCKED_IPS or 
                    features['dst_ip'] in self.config.BLOCKED_IPS):
                    features['is_suspicious'] = True
                
        except Exception as e:
            self.logger.error(f"Error extracting packet features: {e}")
        
        return features
    
    def analyze_packet(self, packet):
        """Analyze individual packet for threats"""
        features = self.extract_packet_features(packet)
        
        # Update traffic statistics
        self.traffic_stats['total_packets'] += 1
        
        if features['protocol'] == 'TCP':
            self.traffic_stats['tcp_packets'] += 1
        elif features['protocol'] == 'UDP':
            self.traffic_stats['udp_packets'] += 1
        elif features['protocol'] == 'ICMP':
            self.traffic_stats['icmp_packets'] += 1
        
        if features['is_suspicious']:
            self.traffic_stats['suspicious_packets'] += 1
        
        # Track connections per IP
        src_ip = features['src_ip']
        if src_ip:
            self.connection_tracker[src_ip] += 1
            
            # Check for potential DDoS
            if self.connection_tracker[src_ip] > self.config.MAX_CONNECTIONS_PER_IP:
                features['is_suspicious'] = True
                self.logger.warning(f"Potential DDoS detected from {src_ip}")
        
        # Add to packet buffer
        self.packet_buffer.append(features)
        
        return features
    
    def packet_handler(self, packet):
        """Handle captured packets"""
        try:
            self.analyze_packet(packet)
        except Exception as e:
            self.logger.error(f"Error handling packet: {e}")
    
    def start_monitoring(self, interface=None):
        """Start network monitoring"""
        if self.is_monitoring:
            self.logger.warning("Monitoring already in progress")
            return
        
        if interface is None:
            interface = self.select_interface()
        
        if interface is None:
            self.logger.error("No suitable network interface found")
            return
        
        self.is_monitoring = True
        self.logger.info(f"Starting network monitoring on interface: {interface}")
        
        def monitor():
            try:
                scapy.sniff(
                    iface=interface,
                    prn=self.packet_handler,
                    stop_filter=lambda x: not self.is_monitoring,
                    timeout=self.config.CAPTURE_TIMEOUT
                )
            except Exception as e:
                self.logger.error(f"Error during packet capture: {e}")
                self.is_monitoring = False
        
        self.monitor_thread = threading.Thread(target=monitor, daemon=True)
        self.monitor_thread.start()
    
    def stop_monitoring(self):
        """Stop network monitoring"""
        self.is_monitoring = False
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5)
        self.logger.info("Network monitoring stopped")
    
    def get_recent_packets(self, count=100):
        """Get recent packets for analysis"""
        return list(self.packet_buffer)[-count:]
    
    def get_traffic_summary(self):
        """Get traffic statistics summary"""
        return {
            **self.traffic_stats,
            'active_connections': len(self.connection_tracker),
            'top_talkers': dict(sorted(self.connection_tracker.items(), 
                                     key=lambda x: x[1], reverse=True)[:10])
        }
    
    def export_to_dataframe(self):
        """Export packet data to pandas DataFrame"""
        if not self.packet_buffer:
            return pd.DataFrame()
        
        df = pd.DataFrame(list(self.packet_buffer))
        return df
    
    def reset_stats(self):
        """Reset traffic statistics"""
        self.traffic_stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'suspicious_packets': 0
        }
        self.connection_tracker.clear()
        self.packet_buffer.clear()
        self.logger.info("Traffic statistics reset")
