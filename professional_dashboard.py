#!/usr/bin/env python3
"""
Professional AI Threat Detection Dashboard
Modern, sleek interface with advanced visualizations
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
import random
from collections import deque
import dash_bootstrap_components as dbc

# Simple config class for standalone operation
class Config:
    DASHBOARD_HOST = '127.0.0.1'
    DASHBOARD_PORT = 8050
    DASHBOARD_DEBUG = False

# Custom CSS for professional styling
CUSTOM_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

:root {
    --primary-bg: #0a0e1a;
    --secondary-bg: #1a1f2e;
    --card-bg: #242b3d;
    --accent-blue: #00d4ff;
    --accent-green: #00ff88;
    --accent-red: #ff4757;
    --accent-orange: #ffa726;
    --text-primary: #ffffff;
    --text-secondary: #8892b0;
    --border-color: #2d3748;
}

body {
    font-family: 'Inter', sans-serif !important;
    background: linear-gradient(135deg, var(--primary-bg) 0%, #0f1419 100%) !important;
    color: var(--text-primary) !important;
    margin: 0 !important;
    padding: 0 !important;
}

.main-container {
    background: transparent !important;
    min-height: 100vh;
}

.header-section {
    background: linear-gradient(135deg, var(--secondary-bg) 0%, var(--card-bg) 100%);
    border: 1px solid var(--border-color);
    border-radius: 16px;
    padding: 2rem;
    margin-bottom: 2rem;
    box-shadow: 0 8px 32px rgba(0, 212, 255, 0.1);
    backdrop-filter: blur(10px);
}

.header-title {
    font-size: 2.5rem;
    font-weight: 700;
    background: linear-gradient(135deg, var(--accent-blue) 0%, var(--accent-green) 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    text-align: center;
    margin-bottom: 0.5rem;
}

.header-subtitle {
    color: var(--text-secondary);
    text-align: center;
    font-size: 1.1rem;
    font-weight: 400;
}

.stat-card {
    background: linear-gradient(135deg, var(--card-bg) 0%, rgba(36, 43, 61, 0.8) 100%);
    border: 1px solid var(--border-color);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
    backdrop-filter: blur(10px);
    transition: all 0.3s ease;
    position: relative;
    overflow: hidden;
}

.stat-card:hover {
    transform: translateY(-4px);
    box-shadow: 0 12px 40px rgba(0, 212, 255, 0.2);
    border-color: var(--accent-blue);
}

.stat-card::before {
    content: '';
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3px;
    background: linear-gradient(90deg, var(--accent-blue), var(--accent-green));
}

.stat-number {
    font-size: 2.5rem;
    font-weight: 700;
    margin: 0.5rem 0;
}

.stat-title {
    color: var(--text-secondary);
    font-size: 0.9rem;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 1px;
    margin-bottom: 0.5rem;
}

.stat-description {
    color: var(--text-secondary);
    font-size: 0.85rem;
}

.status-active { color: var(--accent-green); }
.status-inactive { color: var(--accent-red); }
.threat-critical { color: var(--accent-red); }
.threat-high { color: var(--accent-orange); }
.threat-medium { color: #ffd93d; }
.threat-low { color: var(--accent-blue); }

.chart-container {
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
}

.chart-title {
    color: var(--text-primary);
    font-size: 1.2rem;
    font-weight: 600;
    margin-bottom: 1rem;
    padding-bottom: 0.5rem;
    border-bottom: 1px solid var(--border-color);
}

.control-panel {
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}

.btn-custom {
    border: none;
    border-radius: 8px;
    padding: 0.75rem 1.5rem;
    font-weight: 500;
    font-size: 0.9rem;
    margin: 0.25rem;
    transition: all 0.3s ease;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.btn-start {
    background: linear-gradient(135deg, var(--accent-green) 0%, #00cc70 100%);
    color: white;
}

.btn-stop {
    background: linear-gradient(135deg, var(--accent-red) 0%, #e63946 100%);
    color: white;
}

.btn-reset {
    background: linear-gradient(135deg, var(--accent-orange) 0%, #f77f00 100%);
    color: white;
}

.btn-export {
    background: linear-gradient(135deg, var(--accent-blue) 0%, #0077be 100%);
    color: white;
}

.btn-custom:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 25px rgba(0, 0, 0, 0.3);
}

.alerts-panel {
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}

.alert-item {
    background: rgba(255, 71, 87, 0.1);
    border-left: 4px solid var(--accent-red);
    border-radius: 8px;
    padding: 1rem;
    margin: 0.75rem 0;
    transition: all 0.3s ease;
}

.alert-item:hover {
    background: rgba(255, 71, 87, 0.15);
    transform: translateX(4px);
}

.alert-high {
    border-left-color: var(--accent-red);
    background: rgba(255, 71, 87, 0.1);
}

.alert-medium {
    border-left-color: var(--accent-orange);
    background: rgba(255, 167, 38, 0.1);
}

.alert-low {
    border-left-color: var(--accent-blue);
    background: rgba(0, 212, 255, 0.1);
}

.pulse {
    animation: pulse 2s infinite;
}

@keyframes pulse {
    0% { opacity: 1; }
    50% { opacity: 0.7; }
    100% { opacity: 1; }
}

.glow {
    box-shadow: 0 0 20px rgba(0, 212, 255, 0.5);
}

.metric-trend {
    font-size: 0.8rem;
    font-weight: 500;
}

.trend-up { color: var(--accent-green); }
.trend-down { color: var(--accent-red); }
.trend-stable { color: var(--text-secondary); }

/* Scrollbar styling */
::-webkit-scrollbar {
    width: 8px;
}

::-webkit-scrollbar-track {
    background: var(--primary-bg);
}

::-webkit-scrollbar-thumb {
    background: var(--accent-blue);
    border-radius: 4px;
}

::-webkit-scrollbar-thumb:hover {
    background: var(--accent-green);
}
"""

class ProfessionalThreatDashboard:
    def __init__(self, network_analyzer=None, threat_detector=None, anomaly_detector=None, alert_system=None):
        self.config = Config()
        self.network_analyzer = network_analyzer
        self.threat_detector = threat_detector
        self.anomaly_detector = anomaly_detector
        self.alert_system = alert_system
        
        # Enhanced data storage
        self.dashboard_data = {
            'timestamps': deque(maxlen=200),
            'packet_counts': deque(maxlen=200),
            'threat_scores': deque(maxlen=200),
            'anomaly_counts': deque(maxlen=200),
            'protocol_stats': deque(maxlen=100),
            'top_ips': deque(maxlen=50),
            'network_health': deque(maxlen=100),
            'security_score': deque(maxlen=100)
        }
        
        # Initialize Dash app with custom theme
        self.app = dash.Dash(
            __name__, 
            external_stylesheets=[
                dbc.themes.BOOTSTRAP,
                "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css"
            ]
        )
        
        # Add custom CSS
        self.app.index_string = f'''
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
                <footer>
                    {{%config%}}
                    {{%scripts%}}
                    {{%renderer%}}
                </footer>
            </body>
        </html>
        '''
        
        self.setup_layout()
        self.setup_callbacks()
        
        # Start data simulation for demo
        self.is_running = True
        self.data_thread = threading.Thread(target=self.simulate_data, daemon=True)
        self.data_thread.start()
    
    def setup_layout(self):
        """Setup the professional dashboard layout"""
        self.app.layout = dbc.Container([
            # Header Section
            html.Div([
                html.H1("🛡️ CYBER SENTINEL AI", className="header-title"),
                html.P("Advanced Threat Detection & Network Security Intelligence", className="header-subtitle"),
                html.Div([
                    html.Span("🔴 LIVE", className="pulse", style={"color": "#ff4757", "fontWeight": "bold", "marginRight": "10px"}),
                    html.Span("Real-time Monitoring Active", style={"color": "#8892b0"})
                ], style={"textAlign": "center", "marginTop": "1rem"})
            ], className="header-section"),
            
            # Status Dashboard
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.Div("SYSTEM STATUS", className="stat-title"),
                        html.Div([
                            html.I(className="fas fa-shield-alt", style={"marginRight": "10px", "fontSize": "1.5rem"}),
                            html.Span(id="system-status", className="status-active")
                        ], className="stat-number"),
                        html.Div("Network Protection Active", className="stat-description"),
                        html.Div(id="uptime", className="metric-trend trend-up", style={"marginTop": "0.5rem"})
                    ], className="stat-card")
                ], width=3),
                
                dbc.Col([
                    html.Div([
                        html.Div("THREAT LEVEL", className="stat-title"),
                        html.Div([
                            html.I(className="fas fa-exclamation-triangle", style={"marginRight": "10px", "fontSize": "1.5rem"}),
                            html.Span(id="threat-level", className="threat-critical")
                        ], className="stat-number"),
                        html.Div("Active Security Alerts", className="stat-description"),
                        html.Div(id="threat-trend", className="metric-trend", style={"marginTop": "0.5rem"})
                    ], className="stat-card")
                ], width=3),
                
                dbc.Col([
                    html.Div([
                        html.Div("NETWORK TRAFFIC", className="stat-title"),
                        html.Div([
                            html.I(className="fas fa-network-wired", style={"marginRight": "10px", "fontSize": "1.5rem"}),
                            html.Span(id="packet-count", className="threat-low")
                        ], className="stat-number"),
                        html.Div("Packets Analyzed", className="stat-description"),
                        html.Div(id="traffic-trend", className="metric-trend", style={"marginTop": "0.5rem"})
                    ], className="stat-card")
                ], width=3),
                
                dbc.Col([
                    html.Div([
                        html.Div("SECURITY SCORE", className="stat-title"),
                        html.Div([
                            html.I(className="fas fa-chart-line", style={"marginRight": "10px", "fontSize": "1.5rem"}),
                            html.Span(id="security-score", className="status-active")
                        ], className="stat-number"),
                        html.Div("Overall System Health", className="stat-description"),
                        html.Div(id="score-trend", className="metric-trend", style={"marginTop": "0.5rem"})
                    ], className="stat-card")
                ], width=3)
            ], className="mb-4"),
            
            # Advanced Analytics Row
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-chart-area", style={"marginRight": "10px"}),
                            "Real-time Threat Intelligence"
                        ], className="chart-title"),
                        dcc.Graph(id="threat-timeline", config={'displayModeBar': False})
                    ], className="chart-container")
                ], width=8),
                
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-pie-chart", style={"marginRight": "10px"}),
                            "Attack Vectors"
                        ], className="chart-title"),
                        dcc.Graph(id="attack-vectors", config={'displayModeBar': False})
                    ], className="chart-container")
                ], width=4)
            ], className="mb-4"),
            
            # Network Analysis Row
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-globe", style={"marginRight": "10px"}),
                            "Network Traffic Analysis"
                        ], className="chart-title"),
                        dcc.Graph(id="network-analysis", config={'displayModeBar': False})
                    ], className="chart-container")
                ], width=6),
                
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-server", style={"marginRight": "10px"}),
                            "Top Threat Sources"
                        ], className="chart-title"),
                        dcc.Graph(id="threat-sources", config={'displayModeBar': False})
                    ], className="chart-container")
                ], width=6)
            ], className="mb-4"),
            
            # Control Panel
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-cogs", style={"marginRight": "10px"}),
                            "Mission Control"
                        ], className="chart-title"),
                        html.Div([
                            html.Button([
                                html.I(className="fas fa-play", style={"marginRight": "8px"}),
                                "Start Defense"
                            ], id="start-btn", className="btn-custom btn-start"),
                            
                            html.Button([
                                html.I(className="fas fa-stop", style={"marginRight": "8px"}),
                                "Stop Defense"
                            ], id="stop-btn", className="btn-custom btn-stop"),
                            
                            html.Button([
                                html.I(className="fas fa-sync-alt", style={"marginRight": "8px"}),
                                "Reset Systems"
                            ], id="reset-btn", className="btn-custom btn-reset"),
                            
                            html.Button([
                                html.I(className="fas fa-download", style={"marginRight": "8px"}),
                                "Export Intel"
                            ], id="export-btn", className="btn-custom btn-export")
                        ], style={"textAlign": "center"})
                    ], className="control-panel")
                ])
            ], className="mb-4"),
            
            # Threat Intelligence Feed
            dbc.Row([
                dbc.Col([
                    html.Div([
                        html.H4([
                            html.I(className="fas fa-shield-virus", style={"marginRight": "10px"}),
                            "Live Threat Intelligence Feed"
                        ], className="chart-title"),
                        html.Div(id="threat-feed")
                    ], className="alerts-panel")
                ])
            ]),
            
            # Auto-refresh
            dcc.Interval(id='interval-component', interval=2000, n_intervals=0),
            dcc.Store(id='dashboard-store')
            
        ], fluid=True, className="main-container")
    
    def setup_callbacks(self):
        """Setup dashboard callbacks"""
        
        @self.app.callback(
            [Output('system-status', 'children'),
             Output('threat-level', 'children'),
             Output('packet-count', 'children'),
             Output('security-score', 'children'),
             Output('uptime', 'children'),
             Output('threat-trend', 'children'),
             Output('traffic-trend', 'children'),
             Output('score-trend', 'children'),
             Output('threat-timeline', 'figure'),
             Output('attack-vectors', 'figure'),
             Output('network-analysis', 'figure'),
             Output('threat-sources', 'figure'),
             Output('threat-feed', 'children')],
            [Input('interval-component', 'n_intervals')]
        )
        def update_dashboard(n):
            # Simulate real-time data
            current_time = datetime.now()
            
            # Status indicators
            system_status = "OPERATIONAL"
            threat_level = f"{random.randint(1, 15)}"
            packet_count = f"{random.randint(1000, 9999):,}"
            security_score = f"{random.randint(85, 99)}%"
            
            # Trends
            uptime = f"↗ {random.randint(24, 168)}h uptime"
            threat_trend = f"↘ -{random.randint(5, 25)}% from last hour"
            traffic_trend = f"↗ +{random.randint(10, 45)}% network activity"
            score_trend = f"↗ +{random.randint(1, 8)}% security improvement"
            
            # Create advanced charts
            threat_fig = self.create_threat_timeline()
            attack_fig = self.create_attack_vectors()
            network_fig = self.create_network_analysis()
            sources_fig = self.create_threat_sources()
            
            # Create threat feed
            threat_feed = self.create_threat_feed()
            
            return (system_status, threat_level, packet_count, security_score,
                   uptime, threat_trend, traffic_trend, score_trend,
                   threat_fig, attack_fig, network_fig, sources_fig, threat_feed)
    
    def create_threat_timeline(self):
        """Create advanced threat timeline chart"""
        if len(self.dashboard_data['timestamps']) == 0:
            return go.Figure()
        
        fig = go.Figure()
        
        # Add multiple threat indicators
        fig.add_trace(go.Scatter(
            x=list(self.dashboard_data['timestamps']),
            y=list(self.dashboard_data['threat_scores']),
            mode='lines+markers',
            name='Threat Level',
            line=dict(color='#ff4757', width=3),
            fill='tonexty',
            fillcolor='rgba(255, 71, 87, 0.1)'
        ))
        
        fig.add_trace(go.Scatter(
            x=list(self.dashboard_data['timestamps']),
            y=list(self.dashboard_data['security_score']),
            mode='lines',
            name='Security Score',
            line=dict(color='#00ff88', width=2)
        ))
        
        fig.update_layout(
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#ffffff', family='Inter'),
            xaxis=dict(
                gridcolor='rgba(255,255,255,0.1)',
                showgrid=True,
                zeroline=False
            ),
            yaxis=dict(
                gridcolor='rgba(255,255,255,0.1)',
                showgrid=True,
                zeroline=False
            ),
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1
            ),
            margin=dict(l=0, r=0, t=0, b=0),
            height=300
        )
        
        return fig
    
    def create_attack_vectors(self):
        """Create attack vectors pie chart"""
        attack_types = ['DDoS', 'Malware', 'Port Scan', 'Brute Force', 'Phishing']
        values = [random.randint(5, 30) for _ in attack_types]
        colors = ['#ff4757', '#ffa726', '#00d4ff', '#00ff88', '#ff6b6b']
        
        fig = go.Figure(data=[go.Pie(
            labels=attack_types,
            values=values,
            hole=0.4,
            marker=dict(colors=colors, line=dict(color='#1a1f2e', width=2))
        )])
        
        fig.update_layout(
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#ffffff', family='Inter'),
            margin=dict(l=0, r=0, t=0, b=0),
            height=300,
            showlegend=True,
            legend=dict(font=dict(size=10))
        )
        
        return fig
    
    def create_network_analysis(self):
        """Create network analysis chart"""
        protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS']
        normal = [random.randint(100, 500) for _ in protocols]
        suspicious = [random.randint(10, 50) for _ in protocols]
        
        fig = go.Figure()
        
        fig.add_trace(go.Bar(
            name='Normal Traffic',
            x=protocols,
            y=normal,
            marker_color='#00ff88'
        ))
        
        fig.add_trace(go.Bar(
            name='Suspicious Traffic',
            x=protocols,
            y=suspicious,
            marker_color='#ff4757'
        ))
        
        fig.update_layout(
            barmode='stack',
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#ffffff', family='Inter'),
            xaxis=dict(gridcolor='rgba(255,255,255,0.1)'),
            yaxis=dict(gridcolor='rgba(255,255,255,0.1)'),
            margin=dict(l=0, r=0, t=0, b=0),
            height=300
        )
        
        return fig
    
    def create_threat_sources(self):
        """Create threat sources chart"""
        countries = ['Unknown', 'Russia', 'China', 'USA', 'Brazil']
        threat_counts = [random.randint(5, 50) for _ in countries]
        
        fig = go.Figure(data=[go.Bar(
            x=threat_counts,
            y=countries,
            orientation='h',
            marker=dict(
                color=threat_counts,
                colorscale='Reds',
                showscale=False
            )
        )])
        
        fig.update_layout(
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#ffffff', family='Inter'),
            xaxis=dict(gridcolor='rgba(255,255,255,0.1)'),
            yaxis=dict(gridcolor='rgba(255,255,255,0.1)'),
            margin=dict(l=0, r=0, t=0, b=0),
            height=300
        )
        
        return fig
    
    def create_threat_feed(self):
        """Create live threat intelligence feed"""
        threats = [
            {"time": "23:45:12", "type": "DDoS Attack", "source": "192.168.1.45", "severity": "HIGH"},
            {"time": "23:44:58", "type": "Port Scan", "source": "10.0.0.123", "severity": "MEDIUM"},
            {"time": "23:44:33", "type": "Malware Detected", "source": "172.16.0.89", "severity": "CRITICAL"},
            {"time": "23:44:01", "type": "Brute Force", "source": "203.0.113.45", "severity": "HIGH"},
            {"time": "23:43:47", "type": "Suspicious Traffic", "source": "198.51.100.67", "severity": "LOW"}
        ]
        
        feed_items = []
        for threat in threats:
            severity_class = f"alert-{threat['severity'].lower()}"
            icon_map = {
                "DDoS Attack": "fas fa-bomb",
                "Port Scan": "fas fa-search",
                "Malware Detected": "fas fa-virus",
                "Brute Force": "fas fa-hammer",
                "Suspicious Traffic": "fas fa-exclamation-circle"
            }
            
            feed_items.append(
                html.Div([
                    html.Div([
                        html.I(className=icon_map.get(threat['type'], 'fas fa-shield-alt'), 
                              style={"marginRight": "10px", "fontSize": "1.2rem"}),
                        html.Strong(threat['type'], style={"marginRight": "10px"}),
                        html.Span(f"[{threat['severity']}]", 
                                style={"fontWeight": "bold", "marginRight": "10px"}),
                        html.Span(f"Source: {threat['source']}", 
                                style={"color": "#8892b0", "marginRight": "10px"}),
                        html.Span(threat['time'], style={"color": "#8892b0", "fontSize": "0.85rem"})
                    ])
                ], className=f"alert-item {severity_class}")
            )
        
        return feed_items
    
    def simulate_data(self):
        """Simulate real-time data for demo"""
        import random
        
        while self.is_running:
            current_time = datetime.now()
            
            # Add simulated data points
            self.dashboard_data['timestamps'].append(current_time)
            self.dashboard_data['threat_scores'].append(random.uniform(0.1, 0.9))
            self.dashboard_data['security_score'].append(random.uniform(0.7, 1.0))
            self.dashboard_data['packet_counts'].append(random.randint(50, 200))
            
            time.sleep(2)
    
    def run(self, debug=False, host='127.0.0.1', port=8050):
        """Run the professional dashboard"""
        print("🛡️ CYBER SENTINEL AI - Professional Dashboard")
        print("=" * 60)
        print(f"🚀 Starting professional interface...")
        print(f"📊 Dashboard: http://{host}:{port}")
        print(f"🎨 Theme: Professional Cybersecurity")
        print("=" * 60)
        
        try:
            self.app.run(debug=debug, host=host, port=port)
        except Exception as e:
            print(f"❌ Error: {e}")
    
    def stop(self):
        """Stop the dashboard"""
        self.is_running = False

if __name__ == "__main__":
    dashboard = ProfessionalThreatDashboard()
    dashboard.run(debug=False, port=8050)
