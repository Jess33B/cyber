#!/usr/bin/env python3
"""
Professional Launcher for Cyber Sentinel AI
Sleek, modern threat detection system
"""

import subprocess
import sys
import os
import time
import webbrowser
from datetime import datetime

def print_banner():
    """Print professional banner"""
    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║    ██████╗██╗   ██╗██████╗ ███████╗██████╗                  ║
    ║   ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗                 ║
    ║   ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝                 ║
    ║   ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗                 ║
    ║   ╚██████╗   ██║   ██████╔╝███████╗██║  ██║                 ║
    ║    ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝                 ║
    ║                                                              ║
    ║           ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗   ║
    ║           ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║   ║
    ║           ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║   ║
    ║           ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║   ║
    ║           ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║   ║
    ║           ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝   ║
    ║                                                              ║
    ║                    🛡️  AI THREAT DETECTION  🛡️                ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
    
    🔥 PROFESSIONAL CYBERSECURITY DASHBOARD
    ⚡ Real-time AI-Powered Threat Intelligence
    🎯 Advanced Network Security Monitoring
    
    """
    print(banner)

def install_minimal_requirements():
    """Install minimal requirements for professional dashboard"""
    print("🔧 Installing professional dashboard requirements...")
    
    try:
        # Essential packages for the professional dashboard
        packages = [
            "dash>=2.8.0",
            "dash-bootstrap-components>=1.2.0", 
            "plotly>=5.10.0",
            "pandas>=1.5.0",
            "numpy>=1.21.0"
        ]
        
        for package in packages:
            print(f"   📦 Installing {package}...")
            subprocess.check_call([
                sys.executable, "-m", "pip", "install", package, "--quiet"
            ])
        
        print("   ✅ Professional dashboard ready!")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"   ❌ Installation failed: {e}")
        return False

def check_system():
    """Check system requirements"""
    print("🔍 System Check:")
    
    # Check Python version
    python_version = sys.version_info
    if python_version >= (3, 7):
        print(f"   ✅ Python {python_version.major}.{python_version.minor}.{python_version.micro}")
    else:
        print(f"   ❌ Python {python_version.major}.{python_version.minor} (Requires 3.7+)")
        return False
    
    # Check if we can import basic modules
    try:
        import json
        import threading
        import datetime
        print("   ✅ Core modules available")
    except ImportError as e:
        print(f"   ❌ Missing core module: {e}")
        return False
    
    return True

def launch_professional_dashboard():
    """Launch the professional dashboard"""
    print("\n🚀 LAUNCHING CYBER SENTINEL AI")
    print("=" * 60)
    
    try:
        # Import and run professional dashboard
        from professional_dashboard import ProfessionalThreatDashboard
        
        print("🎨 Loading professional interface...")
        dashboard = ProfessionalThreatDashboard()
        
        print("🌐 Starting web server...")
        print("📊 Dashboard URL: http://localhost:8050")
        print("🔥 Professional Theme: ACTIVATED")
        print("⚡ Real-time Updates: ENABLED")
        print("\n🎯 Opening dashboard in browser...")
        
        # Open browser after a short delay
        def open_browser():
            time.sleep(3)
            try:
                webbrowser.open('http://localhost:8050')
            except:
                pass
        
        import threading
        browser_thread = threading.Thread(target=open_browser, daemon=True)
        browser_thread.start()
        
        print("\n" + "="*60)
        print("🛡️  CYBER SENTINEL AI IS NOW ACTIVE")
        print("🔍 Monitoring for threats...")
        print("💻 Press Ctrl+C to stop")
        print("="*60 + "\n")
        
        # Run the dashboard
        dashboard.run(debug=False, host='127.0.0.1', port=8050)
        
    except KeyboardInterrupt:
        print("\n\n🛑 CYBER SENTINEL AI SHUTDOWN")
        print("👋 Thank you for using our professional security platform")
    except ImportError as e:
        print(f"\n❌ Import Error: {e}")
        print("💡 Try running: pip install dash plotly pandas numpy")
    except Exception as e:
        print(f"\n❌ Unexpected Error: {e}")

def main():
    """Main launcher function"""
    os.system('cls' if os.name == 'nt' else 'clear')  # Clear screen
    
    print_banner()
    
    # System checks
    if not check_system():
        print("\n❌ System requirements not met")
        input("Press Enter to exit...")
        return
    
    # Install requirements
    if not install_minimal_requirements():
        print("\n❌ Failed to install requirements")
        input("Press Enter to exit...")
        return
    
    print("\n" + "="*60)
    print("🎯 SYSTEM READY - LAUNCHING PROFESSIONAL INTERFACE")
    print("="*60)
    
    # Launch dashboard
    launch_professional_dashboard()

if __name__ == "__main__":
    main()
