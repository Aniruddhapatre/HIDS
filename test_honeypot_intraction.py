# test_honeypot.py
import socket

s = socket.socket()
s.connect(('172.20.10.2', 2222))

# Receive banner
banner = s.recv(1024)
print(f"Banner: {banner}")

# Send fake SSH version
s.send(b"SSH-2.0-OpenSSH_7.9\r\n")

# See what happens
response = s.recv(1024)
print(f"Response: {response}")

s.close()