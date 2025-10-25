# 🛡️ AI-Driven Threat Detection System

<div align="center">

![Cyber Sentinel AI](https://img.shields.io/badge/Cyber%20Sentinel-AI%20Powered-00d4ff?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Machine Learning](https://img.shields.io/badge/ML-Threat%20Detection-ff4757?style=for-the-badge&logo=tensorflow&logoColor=white)
![Real-time](https://img.shields.io/badge/Real--time-Monitoring-00ff88?style=for-the-badge&logo=grafana&logoColor=white)

**Professional AI-powered cybersecurity solution with real-time threat detection and monitoring**

[🚀 Quick Start](#-quick-start) • [📊 Dashboard](#-dashboard-preview) • [🔧 Features](#-features) • [📖 Documentation](#-documentation)

</div>

## 🎯 Overview

**CYBER SENTINEL AI** is a comprehensive, enterprise-grade threat detection system that combines machine learning, anomaly detection, and real-time network monitoring to provide advanced cybersecurity protection.

### ✨ Key Highlights
- 🤖 **AI-Powered Detection** - Machine learning models for threat identification
- 📊 **Professional Dashboard** - Real-time monitoring with cyberpunk-style UI
- 🚨 **Multi-layered Alerts** - Email, console, and web notifications
- 🔍 **Anomaly Detection** - Statistical and behavioral pattern analysis
- 🌐 **Network Analysis** - Deep packet inspection and traffic monitoring
- 📈 **Live Intelligence** - Real-time threat feeds and security metrics

## 🚀 Quick Start

### Prerequisites
- Python 3.8 or higher
- Administrator privileges (for network monitoring)

### Installation & Launch

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/ai-threat-detection-system.git
cd ai-threat-detection-system

# Option 1: Professional Dashboard (Recommended)
python run_professional.py

# Option 2: Working Dashboard with Controls
python working_dashboard.py

# Option 3: Full System with Network Monitoring
python main.py
```

### 🎮 Dashboard Access
- **Professional UI**: http://localhost:8050
- **Working Dashboard**: http://localhost:8051
- **Demo Version**: `python demo.py` → http://localhost:8080

## 📊 Dashboard Preview

### Professional Interface
- 🎨 **Cyberpunk Theme** - Dark gradient backgrounds with neon accents
- ⚡ **Real-time Updates** - Live charts updating every 2 seconds
- 🎯 **Mission Control** - Functional start/stop/reset controls
- 📈 **Advanced Analytics** - Threat timelines, attack vectors, network analysis

### Key Metrics
- 🛡️ **System Status** - Operational state and uptime
- 🚨 **Threat Level** - Active security alerts count
- 📊 **Security Score** - Overall system health percentage
- 🌐 **Network Traffic** - Packets analyzed and protocol distribution

## 🔧 Features

### 🤖 AI & Machine Learning
- **Isolation Forest** - Unsupervised anomaly detection
- **Random Forest** - Supervised threat classification
- **Ensemble Methods** - Combined ML models for accuracy
- **Adaptive Learning** - Models retrain with new data

### 🔍 Threat Detection
- **Port Scan Detection** - Identifies reconnaissance attempts
- **DDoS Attack Recognition** - Volumetric attack detection
- **Malware Identification** - Suspicious payload analysis
- **Brute Force Detection** - Login attempt monitoring

### 📊 Monitoring & Analytics
- **Real-time Traffic Analysis** - Live packet inspection
- **Protocol Distribution** - TCP/UDP/ICMP breakdown
- **Geographic Threat Mapping** - Source country identification
- **Behavioral Analysis** - User pattern learning

### 🚨 Alert System
- **Multi-channel Notifications** - Email, console, web alerts
- **Severity Classification** - Critical, High, Medium, Low
- **Rate Limiting** - Prevents alert spam
- **Detailed Logging** - Comprehensive audit trails

## 📁 Project Structure

```
ai-threat-detection-system/
├── 🎯 main.py                     # Main application orchestrator
├── 🌐 network_analyzer.py         # Network traffic analysis
├── 🤖 threat_detector.py          # ML-based threat detection
├── 🔍 anomaly_detector.py         # Anomaly detection algorithms
├── 🚨 alert_system.py             # Multi-channel alert system
├── 📊 dashboard.py                # Original dashboard
├── 🎨 professional_dashboard.py   # Professional UI
├── ⚡ working_dashboard.py        # Functional controls version
├── 🚀 run_professional.py         # Professional launcher
├── 🎮 demo.py                     # Demo version
├── ⚙️ config.py                   # Configuration management
├── 📦 requirements.txt            # Python dependencies
├── 🔧 launch.py                   # System launcher
├── 💻 run.bat                     # Windows batch launcher
└── 📖 README.md                   # This file
```

## 🛠️ Configuration

### Environment Variables
Create a `.env` file for custom settings:

```env
# Network Settings
NETWORK_INTERFACE=auto
PACKET_COUNT=1000
CAPTURE_TIMEOUT=60

# ML Settings
THREAT_CONFIDENCE_THRESHOLD=0.8
ANOMALY_THRESHOLD=0.95

# Dashboard Settings
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8050

# Alert Settings
ENABLE_EMAIL_ALERTS=False
EMAIL_SMTP_SERVER=smtp.gmail.com
ALERT_RECIPIENTS=admin@company.com
```

## 📖 Documentation

### 🎯 Usage Examples

#### Start Professional Monitoring
```python
from professional_dashboard import ProfessionalThreatDashboard
dashboard = ProfessionalThreatDashboard()
dashboard.run(port=8050)
```

#### Configure Threat Detection
```python
from threat_detector import ThreatDetector
detector = ThreatDetector()
detector.train_models()  # Train with custom data
result = detector.predict_threat(packet_data)
```

#### Setup Custom Alerts
```python
from alert_system import AlertSystem
alerts = AlertSystem()
alerts.create_alert('threat_detected', 'high', 'DDoS Attack', details)
```

### 🔒 Security Considerations
- **Admin Privileges**: Required for network packet capture
- **Firewall Rules**: Configure appropriate network access
- **Data Privacy**: Ensure compliance with local regulations
- **API Keys**: Store credentials securely in environment variables

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Scapy** - Network packet manipulation
- **Scikit-learn** - Machine learning algorithms
- **Dash & Plotly** - Interactive web dashboards
- **Rich** - Beautiful console output

## 📞 Support

- 🐛 **Bug Reports**: [Issues](https://github.com/YOUR_USERNAME/ai-threat-detection-system/issues)
- 💡 **Feature Requests**: [Discussions](https://github.com/YOUR_USERNAME/ai-threat-detection-system/discussions)
- 📧 **Contact**: your.email@example.com

---

<div align="center">

**⭐ Star this repository if you found it helpful!**

Made with ❤️ for cybersecurity professionals

</div>
"# ai-threat-detection-system" 
