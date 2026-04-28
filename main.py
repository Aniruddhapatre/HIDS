#!/usr/bin/env python3
"""
CyberTrap: Hybrid Intrusion Detection and Deception System
"""

import argparse
import threading
import signal
import sys
import os
import webbrowser
import time
from core.hids_engine import HIDSEngine
from honeypot.enhanced_honeypot import EnhancedHoneypot
from utils.logger import setup_logging
from config.settings import MONITOR_INTERFACE, HONEYPOT_PORT
from dashboard.app import app as dashboard_app

# Global flag to track if dashboard opened
dashboard_opened = False

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    print("\n[+] Shutting down CyberTrap...")
    sys.exit(0)

def open_dashboard():
    """Open dashboard in browser after a short delay"""
    global dashboard_opened
    time.sleep(3)  # Wait for Flask to start
    if not dashboard_opened:
        print("[+] Opening dashboard in your browser...")
        webbrowser.open('http://localhost:5000')
        dashboard_opened = True

def main():
    parser = argparse.ArgumentParser(description='CyberTrap - Hybrid IDS and Deception System')
    parser.add_argument('--interface', default=MONITOR_INTERFACE, help='Network interface to monitor')
    parser.add_argument('--honeypot-port', type=int, default=HONEYPOT_PORT, help='Honeypot listening port')
    parser.add_argument('--no-honeypot', action='store_true', help='Disable honeypot')
    parser.add_argument('--no-hids', action='store_true', help='Disable HIDS')
    parser.add_argument('--no-dashboard', action='store_true', help='Disable dashboard')
    parser.add_argument('--no-browser', action='store_true', help='Don\'t auto-open browser')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging()
    
    print("""
    ╔═══════════════════════════════════════════╗
    ║     CyberTrap - Hybrid IDS & Deception    ║
    ║     ML-Powered + Threat Intelligence      ║
    ║         No Npcap Required!                ║
    ╚═══════════════════════════════════════════╝
    """)
    
    # Start components
    threads = []
    
    if not args.no_honeypot:
        honeypot = EnhancedHoneypot(port=args.honeypot_port)
        t1 = threading.Thread(target=honeypot.start, daemon=True)
        t1.start()
        threads.append(t1)
        print(f"[+] Honeypot thread started on port {args.honeypot_port}")
    
    if not args.no_hids:
        hids = HIDSEngine()
        t2 = threading.Thread(target=hids.start, args=(args.interface,), daemon=True)
        t2.start()
        threads.append(t2)
        print(f"[+] HIDS thread started on interface {args.interface}")
        print(f"[+] Using Layer 3 socket capture (no Npcap required)")
    
    # Start dashboard
    if not args.no_dashboard:
        print(f"[+] Starting dashboard on http://localhost:5000")
        t3 = threading.Thread(
            target=dashboard_app.run,
            kwargs={'host': '0.0.0.0', 'port': 5000, 'debug': False, 'threaded': True},
            daemon=True
        )
        t3.start()
        threads.append(t3)
        
        # Auto-open browser if not disabled
        if not args.no_browser:
            threading.Thread(target=open_dashboard, daemon=True).start()
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    print("\n[+] CyberTrap is running. Press Ctrl+C to stop.\n")
    print("[+] Dashboard available at: http://localhost:5000")
    if not args.no_browser:
        print("[+] Opening dashboard automatically in 3 seconds...")
    
    # Keep main thread alive
    try:
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()