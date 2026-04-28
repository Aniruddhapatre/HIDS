# 1. Run full CyberTrap (all features)
python main.py

# 2. Add firewall rule for honeypot
New-NetFirewallRule -DisplayName "CyberTrap-Honeypot" -Direction Inbound -Protocol TCP -LocalPort 2222 -Action Allow

# 3. Remove firewall rule
Remove-NetFirewallRule -DisplayName "CyberTrap-Honeypot"

# 4. Show redirected IPs
netsh advfirewall firewall show rule name=all | findstr "CyberTrap"

# 5. Flush DNS (if having connection issues)
ipconfig /flushdns