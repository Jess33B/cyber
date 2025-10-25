#!/usr/bin/env python3
"""
Demo version of AI Threat Detection System
Works without admin privileges using simulated data
"""

import sys
import os
import time
import threading
import random
from datetime import datetime, timedelta
from collections import deque
import json

# Simple demo dashboard using basic web server
try:
    from http.server import HTTPServer, BaseHTTPRequestHandler
    import webbrowser
    import urllib.parse
except ImportError:
    print("Basic web server not available")

class DemoThreatDetector:
    def __init__(self):
        self.threat_history = deque(maxlen=100)
        self.packet_count = 0
        self.threat_count = 0
        self.anomaly_count = 0
        self.is_running = False
        
    def simulate_network_data(self):
        """Simulate network traffic and threats"""
        while self.is_running:
            # Simulate packet processing
            self.packet_count += random.randint(10, 50)
            
            # Simulate threat detection
            if random.random() < 0.1:  # 10% chance of threat
                self.threat_count += 1
                threat = {
                    'timestamp': datetime.now().strftime('%H:%M:%S'),
                    'type': random.choice(['Port Scan', 'DDoS Attack', 'Malware', 'Suspicious Activity']),
                    'severity': random.choice(['High', 'Medium', 'Low']),
                    'source_ip': f"192.168.1.{random.randint(1, 255)}",
                    'confidence': random.uniform(0.7, 0.99)
                }
                self.threat_history.append(threat)
            
            # Simulate anomalies
            if random.random() < 0.15:  # 15% chance of anomaly
                self.anomaly_count += 1
            
            time.sleep(2)
    
    def start(self):
        self.is_running = True
        self.thread = threading.Thread(target=self.simulate_network_data, daemon=True)
        self.thread.start()
    
    def stop(self):
        self.is_running = False
    
    def get_stats(self):
        return {
            'packet_count': self.packet_count,
            'threat_count': self.threat_count,
            'anomaly_count': self.anomaly_count,
            'recent_threats': list(self.threat_history)[-10:]
        }

class DashboardHandler(BaseHTTPRequestHandler):
    detector = None
    
    def do_GET(self):
        if self.path == '/':
            self.send_dashboard()
        elif self.path == '/api/stats':
            self.send_stats()
        elif self.path.startswith('/static/'):
            self.send_static()
        else:
            self.send_error(404)
    
    def send_dashboard(self):
        html = """
<!DOCTYPE html>
<html>
<head>
    <title>AI Threat Detection System - Demo</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body { 
            font-family: Arial, sans-serif; 
            margin: 0; 
            padding: 20px; 
            background: #f5f5f5; 
        }
        .header { 
            text-align: center; 
            background: #2c3e50; 
            color: white; 
            padding: 20px; 
            border-radius: 10px; 
            margin-bottom: 20px; 
        }
        .stats-grid { 
            display: grid; 
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); 
            gap: 20px; 
            margin-bottom: 20px; 
        }
        .stat-card { 
            background: white; 
            padding: 20px; 
            border-radius: 10px; 
            box-shadow: 0 2px 10px rgba(0,0,0,0.1); 
            text-align: center; 
        }
        .stat-number { 
            font-size: 2em; 
            font-weight: bold; 
            margin: 10px 0; 
        }
        .threat-high { color: #e74c3c; }
        .threat-medium { color: #f39c12; }
        .threat-low { color: #3498db; }
        .status-active { color: #27ae60; }
        .threats-panel { 
            background: white; 
            padding: 20px; 
            border-radius: 10px; 
            box-shadow: 0 2px 10px rgba(0,0,0,0.1); 
        }
        .threat-item { 
            padding: 10px; 
            border-left: 4px solid #e74c3c; 
            margin: 10px 0; 
            background: #fdf2f2; 
        }
        .controls { 
            text-align: center; 
            margin: 20px 0; 
        }
        button { 
            padding: 10px 20px; 
            margin: 0 10px; 
            border: none; 
            border-radius: 5px; 
            cursor: pointer; 
            font-size: 16px; 
        }
        .btn-success { background: #27ae60; color: white; }
        .btn-danger { background: #e74c3c; color: white; }
        .refresh-info { 
            text-align: center; 
            color: #7f8c8d; 
            margin-top: 20px; 
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ AI Threat Detection System</h1>
        <p>Real-time Network Security Monitoring (Demo Mode)</p>
    </div>
    
    <div class="stats-grid">
        <div class="stat-card">
            <h3>System Status</h3>
            <div class="stat-number status-active" id="status">🟢 ACTIVE</div>
            <p>Monitoring Network</p>
        </div>
        <div class="stat-card">
            <h3>Packets Analyzed</h3>
            <div class="stat-number" id="packets">0</div>
            <p>Total Processed</p>
        </div>
        <div class="stat-card">
            <h3>Threats Detected</h3>
            <div class="stat-number threat-high" id="threats">0</div>
            <p>Security Alerts</p>
        </div>
        <div class="stat-card">
            <h3>Anomalies Found</h3>
            <div class="stat-number threat-medium" id="anomalies">0</div>
            <p>Unusual Patterns</p>
        </div>
    </div>
    
    <div class="controls">
        <button class="btn-success" onclick="startSystem()">▶️ Start Monitoring</button>
        <button class="btn-danger" onclick="stopSystem()">⏹️ Stop Monitoring</button>
    </div>
    
    <div class="threats-panel">
        <h3>🚨 Recent Threats</h3>
        <div id="threats-list">
            <p>No threats detected yet...</p>
        </div>
    </div>
    
    <div class="refresh-info">
        <p>🔄 Dashboard updates automatically every 3 seconds</p>
        <p>💡 This is a demo version with simulated data</p>
    </div>
    
    <script>
        let isRunning = false;
        
        function updateStats() {
            fetch('/api/stats')
                .then(response => response.json())
                .then(data => {
                    document.getElementById('packets').textContent = data.packet_count;
                    document.getElementById('threats').textContent = data.threat_count;
                    document.getElementById('anomalies').textContent = data.anomaly_count;
                    
                    // Update threats list
                    const threatsList = document.getElementById('threats-list');
                    if (data.recent_threats.length === 0) {
                        threatsList.innerHTML = '<p>No threats detected yet...</p>';
                    } else {
                        threatsList.innerHTML = data.recent_threats.map(threat => 
                            `<div class="threat-item">
                                <strong>${threat.type}</strong> - ${threat.severity} Severity<br>
                                <small>Source: ${threat.source_ip} | Time: ${threat.timestamp} | Confidence: ${(threat.confidence * 100).toFixed(1)}%</small>
                            </div>`
                        ).join('');
                    }
                })
                .catch(error => console.error('Error:', error));
        }
        
        function startSystem() {
            isRunning = true;
            document.getElementById('status').innerHTML = '🟢 ACTIVE';
            console.log('System started');
        }
        
        function stopSystem() {
            isRunning = false;
            document.getElementById('status').innerHTML = '🔴 STOPPED';
            console.log('System stopped');
        }
        
        // Auto-refresh every 3 seconds
        setInterval(updateStats, 3000);
        
        // Initial load
        updateStats();
        startSystem();
    </script>
</body>
</html>
        """
        
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(html.encode())
    
    def send_stats(self):
        if self.detector:
            stats = self.detector.get_stats()
        else:
            stats = {'packet_count': 0, 'threat_count': 0, 'anomaly_count': 0, 'recent_threats': []}
        
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(stats).encode())
    
    def log_message(self, format, *args):
        # Suppress server logs
        pass

def run_demo():
    """Run the demo version"""
    print("🛡️ AI Threat Detection System - Demo Mode")
    print("=" * 50)
    print("🚀 Starting demo server...")
    
    # Create detector
    detector = DemoThreatDetector()
    DashboardHandler.detector = detector
    
    # Start simulation
    detector.start()
    
    # Start web server
    try:
        server = HTTPServer(('localhost', 8080), DashboardHandler)
        print("✅ Demo server started successfully!")
        print("📊 Dashboard: http://localhost:8080")
        print("🔍 Press Ctrl+C to stop")
        print("=" * 50)
        
        # Open browser
        try:
            webbrowser.open('http://localhost:8080')
        except:
            pass
        
        server.serve_forever()
        
    except KeyboardInterrupt:
        print("\n👋 Demo stopped by user")
        detector.stop()
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    run_demo()
