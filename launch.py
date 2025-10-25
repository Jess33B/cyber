#!/usr/bin/env python3
"""
Simple launcher for the AI Threat Detection System
Handles installation and startup
"""

import subprocess
import sys
import os
import time

def install_requirements():
    """Install required packages"""
    print("🔧 Installing required packages...")
    try:
        # Upgrade pip first
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
        
        # Install packages one by one to handle any issues
        packages = [
            "numpy>=1.21.0",
            "pandas>=1.5.0", 
            "scikit-learn>=1.2.0",
            "scapy>=2.4.5",
            "psutil>=5.8.0",
            "matplotlib>=3.5.0",
            "plotly>=5.10.0",
            "dash>=2.8.0",
            "dash-bootstrap-components>=1.2.0",
            "joblib>=1.2.0",
            "python-dotenv>=0.19.0",
            "colorama>=0.4.4",
            "rich>=12.0.0",
            "scipy>=1.8.0"
        ]
        
        for package in packages:
            print(f"Installing {package}...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        
        print("✅ All packages installed successfully!")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Error installing packages: {e}")
        return False

def check_admin_privileges():
    """Check if running with admin privileges (Windows)"""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def main():
    """Main launcher function"""
    print("🛡️ AI Threat Detection System Launcher")
    print("=" * 50)
    
    # Check admin privileges
    if not check_admin_privileges():
        print("⚠️  WARNING: Not running as administrator!")
        print("   Network packet capture may not work properly.")
        print("   For full functionality, run as administrator.")
        print()
    
    # Install requirements
    if not install_requirements():
        print("❌ Failed to install requirements. Exiting.")
        input("Press Enter to exit...")
        return
    
    print("\n🚀 Starting AI Threat Detection System...")
    print("📊 Dashboard will be available at: http://localhost:8050")
    print("🔍 Press Ctrl+C to stop the system")
    print("=" * 50)
    
    # Import and run the main system
    try:
        from main import ThreatDetectionSystem
        system = ThreatDetectionSystem()
        system.run()
    except KeyboardInterrupt:
        print("\n👋 System stopped by user")
    except ImportError as e:
        print(f"❌ Import error: {e}")
        print("Please ensure all files are in the correct directory")
    except Exception as e:
        print(f"❌ Error: {e}")
    
    input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()
