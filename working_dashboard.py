#!/usr/bin/env python3
"""
Working AI Threat Detection Dashboard
Real controls and meaningful data simulation
"""

import dash
from dash import dcc, html, Input, Output, State, callback_context
import plotly.graph_objs as go
import plotly.express as px
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import threading
import time
import json
from collections import deque
import dash_bootstrap_components as dbc

# Enhanced system state management
class ThreatDetectionSystem:
    def __init__(self):
        self.is_monitoring = False
        self.start_time = None
        self.packet_count = 0
        self.threat_count = 0
        self.anomaly_count = 0
        self.security_score = 95
        
        # Real threat patterns
        self.threat_patterns = {
            'normal_hours': [8, 9, 10, 11, 14, 15, 16, 17],  # Business hours
            'attack_hours': [22, 23, 0, 1, 2, 3],  # Night attacks
            'threat_types': ['DDoS Attack', 'Port Scan', 'Malware', 'Brute Force', 'SQL Injection'],
            'source_countries': ['Russia', 'China', 'North Korea', 'Iran', 'Unknown']
        }
        
        # Data storage
        self.timeline_data = {
            'timestamps': deque(maxlen=100),
            'threat_levels': deque(maxlen=100),
            'packet_rates': deque(maxlen=100),
            'security_scores': deque(maxlen=100)
        }
        
        self.recent_threats = deque(maxlen=20)
        self.network_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'HTTP': 0, 'HTTPS': 0}
        
        # Monitoring thread
        self.monitor_thread = None
        self.stop_monitoring_flag = False
    
    def start_monitoring(self):
        """Start the monitoring system"""
        if self.is_monitoring:
            return False
        
        self.is_monitoring = True
        self.start_time = datetime.now()
        self.stop_monitoring_flag = False
        
        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        
        return True
    
    def stop_monitoring(self):
        """Stop the monitoring system"""
        if not self.is_monitoring:
            return False
        
        self.is_monitoring = False
        self.stop_monitoring_flag = True
        
        return True
    
    def reset_stats(self):
        """Reset all statistics"""
        self.packet_count = 0
        self.threat_count = 0
        self.anomaly_count = 0
        self.security_score = 95
        self.timeline_data = {
            'timestamps': deque(maxlen=100),
            'threat_levels': deque(maxlen=100),
            'packet_rates': deque(maxlen=100),
            'security_scores': deque(maxlen=100)
        }
        self.recent_threats.clear()
        self.network_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'HTTP': 0, 'HTTPS': 0}
        return True
    
    def _monitoring_loop(self):
        """Main monitoring loop with realistic patterns"""
        while not self.stop_monitoring_flag and self.is_monitoring:
            current_time = datetime.now()
            current_hour = current_time.hour
            
            # Realistic packet generation based on time
            if current_hour in self.threat_patterns['normal_hours']:
                # Business hours - normal traffic
                packet_increment = np.random.randint(50, 200)
                threat_probability = 0.05  # 5% chance
            elif current_hour in self.threat_patterns['attack_hours']:
                # Night hours - higher threat activity
                packet_increment = np.random.randint(20, 100)
                threat_probability = 0.25  # 25% chance
            else:
                # Other hours - moderate activity
                packet_increment = np.random.randint(30, 150)
                threat_probability = 0.10  # 10% chance
            
            # Update packet count
            self.packet_count += packet_increment
            
            # Update network protocol stats realistically
            tcp_ratio = 0.7 + np.random.normal(0, 0.1)
            udp_ratio = 0.2 + np.random.normal(0, 0.05)
            
            self.network_stats['TCP'] += int(packet_increment * tcp_ratio)
            self.network_stats['UDP'] += int(packet_increment * udp_ratio)
            self.network_stats['ICMP'] += int(packet_increment * 0.05)
            self.network_stats['HTTP'] += int(packet_increment * 0.3)
            self.network_stats['HTTPS'] += int(packet_increment * 0.4)
            
            # Generate threats based on probability
            if np.random.random() < threat_probability:
                self._generate_threat()
            
            # Generate anomalies
            if np.random.random() < 0.15:
                self.anomaly_count += 1
                self.security_score = max(70, self.security_score - np.random.randint(1, 3))
            else:
                # Gradually improve security score
                self.security_score = min(99, self.security_score + 0.1)
            
            # Update timeline data
            threat_level = min(100, (self.threat_count / max(1, self.packet_count / 1000)) * 100)
            
            self.timeline_data['timestamps'].append(current_time)
            self.timeline_data['threat_levels'].append(threat_level)
            self.timeline_data['packet_rates'].append(packet_increment)
            self.timeline_data['security_scores'].append(self.security_score)
            
            time.sleep(2)  # Update every 2 seconds
    
    def _generate_threat(self):
        """Generate a realistic threat"""
        threat_type = np.random.choice(self.threat_patterns['threat_types'])
        source_country = np.random.choice(self.threat_patterns['source_countries'])
        
        # Generate realistic IP based on country
        if source_country == 'Russia':
            ip = f"185.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}"
        elif source_country == 'China':
            ip = f"202.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}"
        else:
            ip = f"{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}"
        
        severity_levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        severity_weights = [0.3, 0.4, 0.2, 0.1]  # More low/medium threats
        severity = np.random.choice(severity_levels, p=severity_weights)
        
        threat = {
            'timestamp': datetime.now().strftime('%H:%M:%S'),
            'type': threat_type,
            'source_ip': ip,
            'source_country': source_country,
            'severity': severity,
            'confidence': np.random.uniform(0.75, 0.98)
        }
        
        self.recent_threats.append(threat)
        self.threat_count += 1
        
        # Decrease security score based on severity
        score_impact = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 4, 'CRITICAL': 8}
        self.security_score = max(60, self.security_score - score_impact[severity])
    
    def get_status(self):
        """Get current system status"""
        uptime = "0h 0m"
        if self.start_time:
            delta = datetime.now() - self.start_time
            hours = delta.seconds // 3600
            minutes = (delta.seconds % 3600) // 60
            uptime = f"{hours}h {minutes}m"
        
        return {
            'is_monitoring': self.is_monitoring,
            'uptime': uptime,
            'packet_count': self.packet_count,
            'threat_count': self.threat_count,
            'anomaly_count': self.anomaly_count,
            'security_score': round(self.security_score, 1),
            'timeline_data': dict(self.timeline_data),
            'recent_threats': list(self.recent_threats),
            'network_stats': self.network_stats.copy()
        }

# Global system instance
threat_system = ThreatDetectionSystem()

# Custom CSS (same as before but more compact)
CUSTOM_CSS = """
body { 
    font-family: 'Inter', sans-serif; 
    background: linear-gradient(135deg, #0a0e1a 0%, #0f1419 100%); 
    color: white; 
    margin: 0; 
}
.stat-card { 
    background: linear-gradient(135deg, #242b3d 0%, rgba(36, 43, 61, 0.8) 100%); 
    border: 1px solid #2d3748; 
    border-radius: 16px; 
    padding: 1.5rem; 
    margin-bottom: 1.5rem; 
    transition: all 0.3s ease; 
}
.stat-card:hover { 
    transform: translateY(-4px); 
    box-shadow: 0 12px 40px rgba(0, 212, 255, 0.2); 
}
.btn-custom { 
    border: none; 
    border-radius: 8px; 
    padding: 0.75rem 1.5rem; 
    font-weight: 500; 
    margin: 0.25rem; 
    transition: all 0.3s ease; 
}
.btn-start { background: linear-gradient(135deg, #00ff88 0%, #00cc70 100%); color: white; }
.btn-stop { background: linear-gradient(135deg, #ff4757 0%, #e63946 100%); color: white; }
.btn-reset { background: linear-gradient(135deg, #ffa726 0%, #f77f00 100%); color: white; }
.status-active { color: #00ff88; }
.status-inactive { color: #ff4757; }
.threat-critical { color: #ff4757; }
.threat-high { color: #ffa726; }
.threat-medium { color: #ffd93d; }
.threat-low { color: #00d4ff; }
"""

# Initialize Dash app
app = dash.Dash(__name__, external_stylesheets=[dbc.themes.BOOTSTRAP])
app.index_string = f'''
<!DOCTYPE html>
<html>
<head>
    {{%metas%}}
    <title>{{%title%}}</title>
    {{%favicon%}}
    {{%css%}}
    <style>{CUSTOM_CSS}</style>
</head>
<body>
    {{%app_entry%}}
    <footer>{{%config%}}{{%scripts%}}{{%renderer%}}</footer>
</body>
</html>
'''

# Layout
app.layout = dbc.Container([
    # Header
    html.Div([
        html.H1("🛡️ CYBER SENTINEL AI", style={'textAlign': 'center', 'color': '#00d4ff', 'marginBottom': '10px'}),
        html.P("Advanced Threat Detection & Network Security Intelligence", style={'textAlign': 'center', 'color': '#8892b0'}),
        html.Div(id="live-indicator", style={'textAlign': 'center', 'marginTop': '10px'})
    ], style={'background': '#1a1f2e', 'padding': '2rem', 'borderRadius': '16px', 'marginBottom': '2rem'}),
    
    # Status Cards
    dbc.Row([
        dbc.Col([
            html.Div([
                html.H4("SYSTEM STATUS"),
                html.H2(id="system-status", className="status-inactive"),
                html.P(id="uptime-display")
            ], className="stat-card")
        ], width=3),
        dbc.Col([
            html.Div([
                html.H4("ACTIVE THREATS"),
                html.H2(id="threat-count", className="threat-critical"),
                html.P("Security Alerts")
            ], className="stat-card")
        ], width=3),
        dbc.Col([
            html.Div([
                html.H4("PACKETS ANALYZED"),
                html.H2(id="packet-count"),
                html.P("Network Traffic")
            ], className="stat-card")
        ], width=3),
        dbc.Col([
            html.Div([
                html.H4("SECURITY SCORE"),
                html.H2(id="security-score", className="status-active"),
                html.P("System Health")
            ], className="stat-card")
        ], width=3)
    ]),
    
    # Charts
    dbc.Row([
        dbc.Col([
            dcc.Graph(id="threat-timeline")
        ], width=8),
        dbc.Col([
            dcc.Graph(id="network-protocols")
        ], width=4)
    ], className="mb-4"),
    
    # Mission Control
    dbc.Row([
        dbc.Col([
            html.Div([
                html.H4("🎮 MISSION CONTROL", style={'marginBottom': '20px'}),
                html.Div([
                    html.Button("▶️ START MONITORING", id="start-btn", className="btn-custom btn-start"),
                    html.Button("⏹️ STOP MONITORING", id="stop-btn", className="btn-custom btn-stop"),
                    html.Button("🔄 RESET STATS", id="reset-btn", className="btn-custom btn-reset"),
                ], style={'textAlign': 'center'}),
                html.Div(id="control-feedback", style={'marginTop': '15px', 'textAlign': 'center'})
            ], style={'background': '#242b3d', 'padding': '20px', 'borderRadius': '16px'})
        ])
    ], className="mb-4"),
    
    # Threat Feed
    dbc.Row([
        dbc.Col([
            html.Div([
                html.H4("🚨 LIVE THREAT FEED"),
                html.Div(id="threat-feed")
            ], style={'background': '#242b3d', 'padding': '20px', 'borderRadius': '16px'})
        ])
    ]),
    
    # Auto-refresh
    dcc.Interval(id='interval-component', interval=2000, n_intervals=0)
])

# Callbacks
@app.callback(
    [Output('system-status', 'children'),
     Output('system-status', 'className'),
     Output('live-indicator', 'children'),
     Output('uptime-display', 'children'),
     Output('threat-count', 'children'),
     Output('packet-count', 'children'),
     Output('security-score', 'children'),
     Output('threat-timeline', 'figure'),
     Output('network-protocols', 'figure'),
     Output('threat-feed', 'children')],
    [Input('interval-component', 'n_intervals')]
)
def update_dashboard(n):
    status = threat_system.get_status()
    
    # System status
    if status['is_monitoring']:
        sys_status = "OPERATIONAL"
        sys_class = "status-active"
        live_indicator = html.Span("🔴 LIVE MONITORING", style={'color': '#ff4757', 'fontWeight': 'bold'})
    else:
        sys_status = "OFFLINE"
        sys_class = "status-inactive"
        live_indicator = html.Span("⚫ SYSTEM OFFLINE", style={'color': '#8892b0'})
    
    # Create timeline chart
    timeline_fig = go.Figure()
    if len(status['timeline_data']['timestamps']) > 0:
        timeline_fig.add_trace(go.Scatter(
            x=list(status['timeline_data']['timestamps']),
            y=list(status['timeline_data']['threat_levels']),
            mode='lines+markers',
            name='Threat Level',
            line=dict(color='#ff4757', width=3)
        ))
        timeline_fig.add_trace(go.Scatter(
            x=list(status['timeline_data']['timestamps']),
            y=list(status['timeline_data']['security_scores']),
            mode='lines',
            name='Security Score',
            line=dict(color='#00ff88', width=2)
        ))
    
    timeline_fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        title="Real-time Threat Intelligence",
        height=300
    )
    
    # Network protocols chart
    protocols = list(status['network_stats'].keys())
    values = list(status['network_stats'].values())
    
    protocol_fig = go.Figure(data=[go.Pie(
        labels=protocols,
        values=values,
        hole=0.4
    )])
    protocol_fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        title="Network Protocols",
        height=300
    )
    
    # Threat feed
    threat_items = []
    for threat in status['recent_threats'][-5:]:  # Show last 5 threats
        severity_colors = {
            'CRITICAL': '#ff4757',
            'HIGH': '#ffa726', 
            'MEDIUM': '#ffd93d',
            'LOW': '#00d4ff'
        }
        
        threat_items.append(
            html.Div([
                html.Strong(f"{threat['type']} [{threat['severity']}]", 
                           style={'color': severity_colors[threat['severity']]}),
                html.Br(),
                html.Small(f"Source: {threat['source_ip']} ({threat['source_country']}) | {threat['timestamp']}")
            ], style={'padding': '10px', 'borderLeft': f'4px solid {severity_colors[threat["severity"]]}', 
                     'margin': '5px 0', 'background': 'rgba(255,255,255,0.05)'})
        )
    
    if not threat_items:
        threat_items = [html.P("No threats detected", style={'color': '#8892b0'})]
    
    return (sys_status, sys_class, live_indicator, f"Uptime: {status['uptime']}", 
            status['threat_count'], f"{status['packet_count']:,}", f"{status['security_score']}%",
            timeline_fig, protocol_fig, threat_items)

@app.callback(
    Output('control-feedback', 'children'),
    [Input('start-btn', 'n_clicks'),
     Input('stop-btn', 'n_clicks'), 
     Input('reset-btn', 'n_clicks')],
    prevent_initial_call=True
)
def handle_controls(start_clicks, stop_clicks, reset_clicks):
    ctx = callback_context
    if not ctx.triggered:
        return ""
    
    button_id = ctx.triggered[0]['prop_id'].split('.')[0]
    
    if button_id == 'start-btn':
        if threat_system.start_monitoring():
            return html.Div("✅ MONITORING STARTED", style={'color': '#00ff88', 'fontWeight': 'bold'})
        else:
            return html.Div("⚠️ ALREADY MONITORING", style={'color': '#ffa726', 'fontWeight': 'bold'})
    
    elif button_id == 'stop-btn':
        if threat_system.stop_monitoring():
            return html.Div("🛑 MONITORING STOPPED", style={'color': '#ff4757', 'fontWeight': 'bold'})
        else:
            return html.Div("⚠️ NOT MONITORING", style={'color': '#ffa726', 'fontWeight': 'bold'})
    
    elif button_id == 'reset-btn':
        threat_system.reset_stats()
        return html.Div("🔄 STATS RESET", style={'color': '#00d4ff', 'fontWeight': 'bold'})
    
    return ""

if __name__ == "__main__":
    print("🛡️ CYBER SENTINEL AI - Working Dashboard")
    print("📊 Dashboard: http://localhost:8051")
    print("🎮 Mission Control: FUNCTIONAL")
    print("📈 Data: REALISTIC PATTERNS")
    app.run(debug=False, host='127.0.0.1', port=8051)
