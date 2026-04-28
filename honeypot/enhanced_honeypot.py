# honeypot/enhanced_honeypot.py - Improved SSH handling

import socket
import threading
import logging
import json
import time
import random
import string
from datetime import datetime
from collections import defaultdict
from utils.logger import get_logger
# Add this with your other imports
from utils.database import DatabaseManager
from core.threat_intel import ThreatIntel

class EnhancedHoneypot:
    def __init__(self, port=2222):
        self.port = port
        self.logger = get_logger('Honeypot')
        self.threat_intel = ThreatIntel()
        self.db = DatabaseManager()  # ← ADD THIS LINE
        self.attack_patterns = defaultdict(list)
    # ... rest of your code
        # ... rest of your init code
        
    def create_fake_filesystem(self):
        """Create a realistic fake filesystem"""
        return {
            '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n',
            '/etc/shadow': 'root:$6$xyz$encrypted_hash:18937:0:99999:7:::\n',
            '/var/www/html/config.php': "<?php\n$db_host = 'localhost';\n$db_user = 'admin';\n$db_pass = 'SuperSecret123!';\n?>",
            '/home/user/.bash_history': 'ls\ncd /var/www\nvim config.php\nssh root@192.168.1.100\n',
            '/root/.ssh/id_rsa': '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...fakekey...\n-----END RSA PRIVATE KEY-----',
            '/tmp/backup.sql': '-- MySQL dump\nCREATE DATABASE company;\nUSE company;\nINSERT INTO users VALUES (1,"admin","hash");\n'
        }
        
    def create_fake_credentials(self):
        """Create fake credentials that trigger alerts when used"""
        creds = []
        for i in range(5):
            creds.append({
                'username': f'admin_{random.randint(100,999)}',
                'password': ''.join(random.choices(string.ascii_letters + string.digits, k=12)),
                'service': random.choice(['ssh', 'ftp', 'mysql']),
                'file': f'/root/credentials_{i}.txt'
            })
        return creds
    
    def handle_ssh(self, client_socket, address):
        """Simulate SSH service"""
        self.logger.info(f"SSH connection from {address[0]}:{address[1]}")
        
        # ← ADD THIS: Log connection to database
        self.db.log_attack(
            src_ip=address[0],
            attack_type='ssh_connection',
            confidence=0.90,
            details={'port': 2222, 'service': 'ssh_honeypot'},
            action='monitoring'
        )
        
        # Rest of your existing code...
        
        try:
            # Send SSH banner
            banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
            client_socket.send(banner.encode())
            
            # Wait for client's SSH version string
            client_socket.settimeout(5)
            client_version = self.recv_line(client_socket)
            
            # Log the client version
            self.logger.info(f"Client SSH version: {client_version}")
            
            # Now send a proper login prompt (this is what attackers expect)
            time.sleep(0.5)
            client_socket.send(b"\r\nUbuntu 20.04.6 LTS (GNU/Linux 5.4.0-150-generic x86_64)\r\n\r\n")
            
            # Start login loop
            attempts = 0
            max_attempts = 5
            
            while attempts < max_attempts:
                # Send login prompt
                client_socket.send(b"login: ")
                username = self.recv_line(client_socket)
                
                if not username:
                    break
                    
                client_socket.send(b"Password: ")
                password = self.recv_line(client_socket)
                
                # Log the attempt (NOW you'll see REAL usernames!)
                self.log_attack(address, 'ssh_bruteforce', {
                    'username': username,
                    'password': password,
                    'attempt': attempts + 1,
                    'client_version': client_version
                })
                
                # Check if credentials match honeytokens
                self.check_honeytoken(username, password, address)
                
                # After 3 attempts, let them in to explore
                if attempts >= 2:
                    client_socket.send(b"\r\n\r\nLast login: " + 
                                    datetime.now().strftime("%a %b %d %H:%M:%S %Y").encode() + 
                                    b" from localhost\r\n")
                    client_socket.send(b"user@ubuntu:~$ ")
                    
                    # Enter shell simulation
                    self.simulate_shell(client_socket, address)
                    return
                else:
                    client_socket.send(b"\r\nAccess denied\r\n")
                
                attempts += 1
                
        except socket.timeout:
            self.logger.debug(f"SSH timeout from {address[0]}")
        except Exception as e:
            self.logger.error(f"SSH handler error: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def handle_telnet(self, client_socket, address):
        """Simulate Telnet service"""
        self.logger.info(f"Telnet connection from {address[0]}:{address[1]}")
        
        try:
            # Send welcome banner
            client_socket.send(b"\r\nWelcome to Ubuntu 20.04.6 LTS\r\n")
            client_socket.send(b"linux login: ")
            
            username = self.recv_line(client_socket)
            client_socket.send(b"Password: ")
            password = self.recv_line(client_socket)
            
            self.log_attack(address, 'telnet_login', {
                'username': username,
                'password': password
            })
            
            # Always grant access
            client_socket.send(b"\r\n\r\nLast login: " + 
                              datetime.now().strftime("%a %b %d %H:%M:%S %Y").encode() + 
                              b" from localhost\r\n")
            client_socket.send(b"user@linux:~$ ")
            
            self.simulate_shell(client_socket, address)
            
        except Exception as e:
            self.logger.error(f"Telnet handler error: {e}")
    
    def handle_http(self, client_socket, address):
        """Simulate web server"""
        self.logger.info(f"HTTP connection from {address[0]}:{address[1]}")
        
        response = """HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
Content-Type: text/html

<!DOCTYPE html>
<html>
<head>
    <title>Internal Portal - Company Intranet</title>
    <style>
        body { font-family: Arial; margin: 40px; background: #f0f0f0; }
        .login-box { background: white; padding: 20px; border-radius: 5px; width: 300px; margin: auto; }
        input { width: 100%; padding: 8px; margin: 5px 0; }
        button { background: #4CAF50; color: white; padding: 10px; width: 100%; border: none; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>Company Intranet Login</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username">
            <input type="password" name="password" placeholder="Password">
            <button type="submit">Login</button>
        </form>
        <!-- TODO: Remove test credentials -->
        <!-- test:Test123! -->
        <!-- admin:Admin123! -->
    </div>
</body>
</html>"""
        
        client_socket.send(response.encode())
        self.log_attack(address, 'http_access', {'method': 'GET', 'path': '/'})
        client_socket.close()
    
    def handle_ftp(self, client_socket, address):
        """Simulate FTP service"""
        self.logger.info(f"FTP connection from {address[0]}:{address[1]}")
        
        try:
            client_socket.send(b"220 (vsFTPd 3.0.3)\r\n")
            
            while True:
                data = client_socket.recv(1024)
                if not data:
                    break
                    
                cmd = data.decode().strip().upper()
                
                if cmd.startswith('USER'):
                    username = cmd[5:]
                    client_socket.send(b"331 Please specify the password.\r\n")
                    self.log_attack(address, 'ftp_user', {'username': username})
                    
                elif cmd.startswith('PASS'):
                    password = cmd[5:]
                    client_socket.send(b"230 Login successful.\r\n")
                    self.log_attack(address, 'ftp_pass', {'password': password})
                    
                elif cmd.startswith('LIST'):
                    client_socket.send(b"150 Here comes the directory listing.\r\n")
                    client_socket.send(b"drwxr-xr-x 2 ftp ftp 4096 Jan 01 10:00 documents\r\n")
                    client_socket.send(b"-rw-r--r-- 1 ftp ftp 1024 Jan 01 10:00 backup.zip\r\n")
                    client_socket.send(b"226 Directory send OK.\r\n")
                    
                elif cmd.startswith('RETR'):
                    client_socket.send(b"150 Opening data connection.\r\n")
                    time.sleep(1)
                    client_socket.send(b"226 Transfer complete.\r\n")
                    
                elif cmd.startswith('QUIT'):
                    client_socket.send(b"221 Goodbye.\r\n")
                    break
                    
                else:
                    client_socket.send(b"500 Unknown command.\r\n")
                    
        except Exception as e:
            self.logger.error(f"FTP handler error: {e}")
        finally:
            client_socket.close()
    
    def simulate_shell(self, client_socket, address):
        """Simulate a fake shell to keep attacker engaged"""
        commands = []
        current_dir = "/home/user"
        
        while True:
            try:
                client_socket.settimeout(30)  # 30 second timeout
                data = client_socket.recv(1024)
                if not data:
                    break
                    
                command = data.decode().strip()
                commands.append(command)
                
                # Log command
                self.log_attack(address, 'shell_command', {'command': command})
                
                # Simulate command responses
                if command.startswith('ls'):
                    if '-la' in command:
                        response = "total 48\ndrwxr-xr-x 5 user user 4096 Jan 1 10:00 .\ndrwxr-xr-x 3 root root 4096 Jan 1 09:00 ..\n-rw------- 1 user user 1024 Jan 1 10:00 .bash_history\n-rw-r--r-- 1 user user 220 Jan 1 09:00 .bash_logout\n-rw-r--r-- 1 user user 3771 Jan 1 09:00 .bashrc\ndrwxr-xr-x 2 user user 4096 Jan 1 10:00 Documents\ndrwxr-xr-x 2 user user 4096 Jan 1 10:00 Downloads\n-rw-r--r-- 1 user user 807 Jan 1 09:00 .profile\n"
                    else:
                        response = "Documents  Downloads  config.php  .bashrc\n"
                        
                elif command.startswith('cd '):
                    new_dir = command[3:]
                    if new_dir == '..':
                        current_dir = '/home'
                    elif new_dir == '/':
                        current_dir = '/'
                    elif new_dir.startswith('/'):
                        current_dir = new_dir
                    else:
                        current_dir = f"{current_dir}/{new_dir}".replace('//', '/')
                    response = ""
                    
                elif command.startswith('cat '):
                    filename = command[4:]
                    if filename in self.fake_filesystem:
                        response = self.fake_filesystem[filename]
                    elif 'passwd' in filename:
                        response = self.fake_filesystem.get('/etc/passwd', 'root:x:0:0:root:/root:/bin/bash\n')
                    elif 'shadow' in filename:
                        response = "cat: /etc/shadow: Permission denied\n"
                    elif 'config' in filename:
                        response = self.fake_filesystem.get('/var/www/html/config.php', "<?php\n// Database configuration\n$db_pass = 'secret123';\n?>")
                    else:
                        response = "cat: " + filename + ": No such file or directory\n"
                        
                elif command == 'pwd':
                    response = current_dir + "\n"
                    
                elif command == 'whoami':
                    response = "user\n"
                    
                elif command == 'id':
                    response = "uid=1000(user) gid=1000(user) groups=1000(user),4(adm),24(cdrom),27(sudo)\n"
                    
                elif command == 'uname -a':
                    response = "Linux ubuntu 5.4.0-150-generic #167-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n"
                    
                elif command == 'ifconfig' or command == 'ip addr':
                    response = "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 172.20.10.2  netmask 255.255.255.240  broadcast 172.20.10.15\n"
                    
                elif command.startswith('wget') or command.startswith('curl'):
                    response = "--2026-03-13 14:45:00--  http://evil.com/payload\nConnecting to evil.com... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 12345 (12K)\nSaving to: 'payload'\n\npayload             100%[===================>]  12.07K  --.-KB/s    in 0.01s\n"
                    
                elif command.startswith('sudo'):
                    response = "[sudo] password for user: "
                    # Don't send newline - wait for password
                    client_socket.send(response.encode())
                    password = self.recv_line(client_socket)
                    self.log_attack(address, 'sudo_password', {'password': password})
                    response = "\nSorry, try again.\n"
                    
                elif command == 'exit' or command == 'logout':
                    client_socket.send(b"logout\n")
                    return
                    
                else:
                    response = f"Command not found: {command}\n"
                
                client_socket.send(response.encode())
                
                # Send prompt for next command
                if current_dir == '/':
                    client_socket.send(b"root@ubuntu:/# ")
                else:
                    client_socket.send(b"user@ubuntu:~$ ")
                
            except socket.timeout:
                # Timeout - close connection
                break
            except Exception as e:
                self.logger.error(f"Shell error: {e}")
                break
    
    def recv_line(self, sock):
        """Receive a line from socket"""
        data = b""
        while True:
            try:
                char = sock.recv(1)
                if char in (b'\n', b'\r', b''):
                    break
                data += char
            except:
                break
        return data.decode().strip()
    
    def log_attack(self, address, attack_type, details):
        """Log attack details to file AND database"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': address[0],
            'src_port': address[1],
            'attack_type': attack_type,
            'details': details
        }
        
        # Write to JSON file
        with open('logs/attacks.json', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        # ← ADD THIS: Save to database for dashboard
        self.db.log_attack(
            src_ip=address[0],
            attack_type=attack_type,
            confidence=0.95,  # High confidence for honeypot detections
            details=details,
            action='redirected_to_honeypot'
        )
        
        # Log to console
        self.logger.warning(f"Attack from {address[0]}: {attack_type} - {details}")
        
        # Check IP reputation
        reputation = self.threat_intel.check_ip_abuseipdb(address[0])
        if reputation and reputation['abuse_confidence_score'] > 50:
            self.logger.critical(f"Known malicious IP {address[0]} engaged in honeypot")
    
    def check_honeytoken(self, username, password, address):
        """Check if credentials match any honeytokens"""
        for cred in self.fake_credentials:
            if cred['username'] == username and cred['password'] == password:
                self.logger.critical(f"HONEYTOKEN TRIGGERED: {address[0]} used fake credentials from {cred['file']}")
                
                # Report to AbuseIPDB
                self.threat_intel.report_ip(
                    address[0],
                    "18,22",  # Categories: Brute-Force, SSH
                    f"Honeytoken credentials used: {username}:{password}"
                )
                return True
        return False
    
    def start(self):
        """Start the honeypot server"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', self.port))
        server.listen(100)
        
        self.logger.info(f"Honeypot listening on port {self.port}")
        print(f"[+] Honeypot started on port {self.port}")
        print(f"[+] Services: SSH, Telnet, HTTP, FTP")
        
        while True:
            try:
                client, addr = server.accept()
                
                # Simple service detection based on first byte
                # In a real scenario, you'd want to implement proper protocol detection
                threading.Thread(target=self.handle_ssh, args=(client, addr)).start()
                
            except Exception as e:
                self.logger.error(f"Error accepting connection: {e}")