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
from config import Config

class ThreatDetectionDashboard:
    def __init__(self, network_analyzer, threat_detector, anomaly_detector, alert_system):
        self.config = Config()
        self.network_analyzer = network_analyzer
        self.threat_detector = threat_detector
        self.anomaly_detector = anomaly_detector
        self.alert_system = alert_system
        
        # Data storage for dashboard
        self.dashboard_data = {
            'timestamps': deque(maxlen=100),
            'packet_counts': deque(maxlen=100),
            'threat_scores': deque(maxlen=100),
            'anomaly_counts': deque(maxlen=100),
            'protocol_stats': deque(maxlen=50),
            'top_ips': deque(maxlen=20)
        }
        
        # Initialize Dash app
        self.app = dash.Dash(__name__, external_stylesheets=[dbc.themes.BOOTSTRAP])
        self.setup_layout()
        self.setup_callbacks()
        
        # Start data collection thread
        self.is_running = True
        self.data_thread = threading.Thread(target=self.collect_data, daemon=True)
        self.data_thread.start()
    
    def setup_layout(self):
        """Setup the dashboard layout"""
        self.app.layout = dbc.Container([
            # Header
            dbc.Row([
                dbc.Col([
                    html.H1("🛡️ AI Threat Detection System", className="text-center mb-4"),
                    html.Hr()
                ])
            ]),
            
            # Status Cards
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("System Status", className="card-title"),
                            html.H2(id="system-status", className="text-success"),
                            html.P("Monitoring Active", className="card-text")
                        ])
                    ], color="light")
                ], width=3),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Active Threats", className="card-title"),
                            html.H2(id="threat-count", className="text-danger"),
                            html.P("Detected Threats", className="card-text")
                        ])
                    ], color="light")
                ], width=3),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Packets Analyzed", className="card-title"),
                            html.H2(id="packet-count", className="text-info"),
                            html.P("Total Packets", className="card-text")
                        ])
                    ], color="light")
                ], width=3),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Anomalies", className="card-title"),
                            html.H2(id="anomaly-count", className="text-warning"),
                            html.P("Detected Anomalies", className="card-text")
                        ])
                    ], color="light")
                ], width=3)
            ], className="mb-4"),
            
            # Main Charts Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Real-time Network Traffic"),
                        dbc.CardBody([
                            dcc.Graph(id="traffic-chart")
                        ])
                    ])
                ], width=6),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Threat Detection Timeline"),
                        dbc.CardBody([
                            dcc.Graph(id="threat-chart")
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),
            
            # Protocol and IP Analysis Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Protocol Distribution"),
                        dbc.CardBody([
                            dcc.Graph(id="protocol-chart")
                        ])
                    ])
                ], width=6),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Top Source IPs"),
                        dbc.CardBody([
                            dcc.Graph(id="ip-chart")
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),
            
            # Alerts Section
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Recent Alerts"),
                        dbc.CardBody([
                            html.Div(id="alerts-table")
                        ])
                    ])
                ])
            ], className="mb-4"),
            
            # Control Panel
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("Control Panel"),
                        dbc.CardBody([
                            dbc.Row([
                                dbc.Col([
                                    dbc.Button("Start Monitoring", id="start-btn", color="success", className="me-2"),
                                    dbc.Button("Stop Monitoring", id="stop-btn", color="danger", className="me-2"),
                                    dbc.Button("Reset Stats", id="reset-btn", color="warning", className="me-2"),
                                    dbc.Button("Export Data", id="export-btn", color="info")
                                ])
                            ])
                        ])
                    ])
                ])
            ]),
            
            # Auto-refresh interval
            dcc.Interval(
                id='interval-component',
                interval=2000,  # Update every 2 seconds
                n_intervals=0
            ),
            
            # Store for data
            dcc.Store(id='dashboard-store')
            
        ], fluid=True)
    
    def setup_callbacks(self):
        """Setup dashboard callbacks"""
        
        @self.app.callback(
            [Output('system-status', 'children'),
             Output('threat-count', 'children'),
             Output('packet-count', 'children'),
             Output('anomaly-count', 'children'),
             Output('traffic-chart', 'figure'),
             Output('threat-chart', 'figure'),
             Output('protocol-chart', 'figure'),
             Output('ip-chart', 'figure'),
             Output('alerts-table', 'children')],
            [Input('interval-component', 'n_intervals')]
        )
        def update_dashboard(n):
            try:
                # Get current statistics
                traffic_stats = self.network_analyzer.get_traffic_summary()
                alert_summary = self.alert_system.get_alert_summary()
                
                # Status indicators
                system_status = "🟢 ACTIVE" if self.network_analyzer.is_monitoring else "🔴 INACTIVE"
                threat_count = alert_summary.get('alert_counts', {}).get('high', 0) + alert_summary.get('alert_counts', {}).get('critical', 0)
                packet_count = traffic_stats.get('total_packets', 0)
                anomaly_count = alert_summary.get('alert_counts', {}).get('medium', 0) + alert_summary.get('alert_counts', {}).get('low', 0)
                
                # Create charts
                traffic_fig = self.create_traffic_chart()
                threat_fig = self.create_threat_chart()
                protocol_fig = self.create_protocol_chart(traffic_stats)
                ip_fig = self.create_ip_chart(traffic_stats)
                
                # Create alerts table
                alerts_table = self.create_alerts_table()
                
                return (system_status, threat_count, packet_count, anomaly_count,
                       traffic_fig, threat_fig, protocol_fig, ip_fig, alerts_table)
                
            except Exception as e:
                # Return default values on error
                empty_fig = go.Figure()
                return "🔴 ERROR", 0, 0, 0, empty_fig, empty_fig, empty_fig, empty_fig, html.Div("Error loading data")
        
        @self.app.callback(
            Output('dashboard-store', 'data'),
            [Input('start-btn', 'n_clicks'),
             Input('stop-btn', 'n_clicks'),
             Input('reset-btn', 'n_clicks')],
            prevent_initial_call=True
        )
        def handle_controls(start_clicks, stop_clicks, reset_clicks):
            ctx = callback_context
            if not ctx.triggered:
                return {}
            
            button_id = ctx.triggered[0]['prop_id'].split('.')[0]
            
            if button_id == 'start-btn':
                if not self.network_analyzer.is_monitoring:
                    self.network_analyzer.start_monitoring()
                return {'action': 'started'}
            
            elif button_id == 'stop-btn':
                if self.network_analyzer.is_monitoring:
                    self.network_analyzer.stop_monitoring()
                return {'action': 'stopped'}
            
            elif button_id == 'reset-btn':
                self.network_analyzer.reset_stats()
                return {'action': 'reset'}
            
            return {}
    
    def create_traffic_chart(self):
        """Create real-time traffic chart"""
        try:
            if len(self.dashboard_data['timestamps']) == 0:
                return go.Figure()
            
            fig = go.Figure()
            
            # Add packet count trace
            fig.add_trace(go.Scatter(
                x=list(self.dashboard_data['timestamps']),
                y=list(self.dashboard_data['packet_counts']),
                mode='lines+markers',
                name='Packets/sec',
                line=dict(color='blue', width=2)
            ))
            
            fig.update_layout(
                title="Network Traffic Rate",
                xaxis_title="Time",
                yaxis_title="Packets per Second",
                hovermode='x unified',
                showlegend=True
            )
            
            return fig
            
        except Exception:
            return go.Figure()
    
    def create_threat_chart(self):
        """Create threat detection timeline chart"""
        try:
            if len(self.dashboard_data['timestamps']) == 0:
                return go.Figure()
            
            fig = go.Figure()
            
            # Add threat score trace
            fig.add_trace(go.Scatter(
                x=list(self.dashboard_data['timestamps']),
                y=list(self.dashboard_data['threat_scores']),
                mode='lines+markers',
                name='Threat Score',
                line=dict(color='red', width=2),
                fill='tonexty'
            ))
            
            # Add threshold line
            fig.add_hline(
                y=self.config.THREAT_CONFIDENCE_THRESHOLD,
                line_dash="dash",
                line_color="orange",
                annotation_text="Threat Threshold"
            )
            
            fig.update_layout(
                title="Threat Detection Score",
                xaxis_title="Time",
                yaxis_title="Threat Score",
                yaxis=dict(range=[0, 1]),
                hovermode='x unified'
            )
            
            return fig
            
        except Exception:
            return go.Figure()
    
    def create_protocol_chart(self, traffic_stats):
        """Create protocol distribution pie chart"""
        try:
            protocols = ['TCP', 'UDP', 'ICMP', 'Other']
            values = [
                traffic_stats.get('tcp_packets', 0),
                traffic_stats.get('udp_packets', 0),
                traffic_stats.get('icmp_packets', 0),
                max(0, traffic_stats.get('total_packets', 0) - 
                    traffic_stats.get('tcp_packets', 0) - 
                    traffic_stats.get('udp_packets', 0) - 
                    traffic_stats.get('icmp_packets', 0))
            ]
            
            fig = px.pie(
                values=values,
                names=protocols,
                title="Protocol Distribution"
            )
            
            return fig
            
        except Exception:
            return go.Figure()
    
    def create_ip_chart(self, traffic_stats):
        """Create top IPs bar chart"""
        try:
            top_talkers = traffic_stats.get('top_talkers', {})
            
            if not top_talkers:
                return go.Figure()
            
            ips = list(top_talkers.keys())[:10]
            counts = list(top_talkers.values())[:10]
            
            fig = go.Figure(data=[
                go.Bar(x=ips, y=counts, marker_color='lightblue')
            ])
            
            fig.update_layout(
                title="Top Source IPs by Packet Count",
                xaxis_title="IP Address",
                yaxis_title="Packet Count",
                xaxis_tickangle=-45
            )
            
            return fig
            
        except Exception:
            return go.Figure()
    
    def create_alerts_table(self):
        """Create alerts table"""
        try:
            active_alerts = self.alert_system.get_active_alerts()
            
            if not active_alerts:
                return html.Div("No active alerts", className="text-muted")
            
            # Create table rows
            table_rows = []
            
            for alert in active_alerts[:10]:  # Show last 10 alerts
                severity_color = {
                    'critical': 'danger',
                    'high': 'warning',
                    'medium': 'info',
                    'low': 'secondary'
                }.get(alert['severity'], 'secondary')
                
                row = html.Tr([
                    html.Td(alert['timestamp'].strftime('%H:%M:%S')),
                    html.Td([
                        dbc.Badge(alert['severity'].upper(), color=severity_color)
                    ]),
                    html.Td(alert['type']),
                    html.Td(alert['title']),
                    html.Td(alert['description'][:50] + "..." if len(alert['description']) > 50 else alert['description'])
                ])
                
                table_rows.append(row)
            
            # Create table
            table = dbc.Table([
                html.Thead([
                    html.Tr([
                        html.Th("Time"),
                        html.Th("Severity"),
                        html.Th("Type"),
                        html.Th("Title"),
                        html.Th("Description")
                    ])
                ]),
                html.Tbody(table_rows)
            ], striped=True, bordered=True, hover=True, size="sm")
            
            return table
            
        except Exception:
            return html.Div("Error loading alerts", className="text-danger")
    
    def collect_data(self):
        """Background thread to collect data for dashboard"""
        while self.is_running:
            try:
                current_time = datetime.now()
                
                # Get current statistics
                traffic_stats = self.network_analyzer.get_traffic_summary()
                
                # Calculate rates
                packet_rate = traffic_stats.get('total_packets', 0)
                if len(self.dashboard_data['packet_counts']) > 0:
                    packet_rate = max(0, packet_rate - sum(self.dashboard_data['packet_counts']))
                
                # Get recent packets for threat analysis
                recent_packets = self.network_analyzer.get_recent_packets(10)
                threat_scores = []
                
                for packet in recent_packets:
                    threat_result = self.threat_detector.predict_threat(packet)
                    threat_scores.append(threat_result.get('confidence', 0))
                
                avg_threat_score = np.mean(threat_scores) if threat_scores else 0
                
                # Update dashboard data
                self.dashboard_data['timestamps'].append(current_time)
                self.dashboard_data['packet_counts'].append(packet_rate)
                self.dashboard_data['threat_scores'].append(avg_threat_score)
                
                # Sleep for update interval
                time.sleep(2)
                
            except Exception as e:
                print(f"Error in data collection: {e}")
                time.sleep(5)
    
    def run(self, debug=False, host='127.0.0.1', port=8050):
        """Run the dashboard server"""
        try:
            self.app.run_server(
                debug=debug,
                host=host,
                port=port,
                dev_tools_hot_reload=False
            )
        except Exception as e:
            print(f"Error running dashboard: {e}")
    
    def stop(self):
        """Stop the dashboard"""
        self.is_running = False
        if self.data_thread.is_alive():
            self.data_thread.join(timeout=5)
