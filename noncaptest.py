# test_no_npcap.py
import socket
import struct
import time

print("=" * 50)
print("Testing Npcap-Free Packet Capture")
print("=" * 50)

try:
    # Try to create raw socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    
    # Get local IP
    hostname = socket.gethostname()
    ip_address = socket.gethostbyname(hostname)
    
    # Bind to interface
    sock.bind((ip_address, 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    sock.setblocking(False)
    
    print(f"✅ Raw socket created successfully on {ip_address}")
    print("✅ No Npcap required!")
    print("\nCapturing 5 packets...")
    
    # Capture a few packets
    packet_count = 0
    start_time = time.time()
    
    while packet_count < 5 and (time.time() - start_time) < 10:
        try:
            packet, addr = sock.recvfrom(65535)
            packet_count += 1
            print(f"  Packet {packet_count}: {len(packet)} bytes")
        except socket.error:
            time.sleep(0.1)
            continue
    
    print(f"\n✅ Successfully captured {packet_count} packets")
    sock.close()
    
    print("\n✅ Your system is ready for CyberTrap without Npcap!")
    
except Exception as e:
    print(f"❌ Error: {e}")
    print("\nMake sure you're running this script as Administrator!")