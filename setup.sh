#!/bin/bash

echo "[+] Setting up CyberTrap..."

# Install dependencies
echo "[+] Installing Python dependencies..."
pip3 install -r requirements.txt

# Create directories
echo "[+] Creating directory structure..."
mkdir -p /var/log/cybertrap
mkdir -p /etc/cybertrap
mkdir -p /var/lib/cybertrap/data
mkdir -p models

# Setup nftables
echo "[+] Configuring firewall..."
cp config/firewall_rules.nft /etc/nftables/cybertrap.conf
echo 'include "/etc/nftables/cybertrap.conf"' >> /etc/nftables.conf

# Enable IP forwarding
echo "[+] Enabling IP forwarding..."
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -p

# Move real SSH to different port
echo "[+] Moving SSH to port 22222..."
sed -i 's/#Port 22/Port 22222/' /etc/ssh/sshd_config
systemctl restart sshd

echo "[+] Setup complete!"
echo ""
echo "Next steps:"
echo "1. Add your AbuseIPDB API key to config/settings.py"
echo "2. Place your trained NSL-KDD model in models/"
echo "3. Run: python3 main.py"