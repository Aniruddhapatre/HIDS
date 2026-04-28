import random
import string
import json
import time
from datetime import datetime
from utils.logger import get_logger

class DeceptionLayer:
    """Advanced deception mechanisms to trap attackers"""
    
    def __init__(self):
        self.logger = get_logger('Deception')
        self.honeytokens = self.create_honeytokens()
        self.fake_services = self.create_fake_services()
        self.breadcrumbs = self.create_breadcrumbs()
        
    def create_honeytokens(self):
        """Create fake credentials that trigger alerts when used"""
        tokens = []
        for i in range(10):
            token = {
                'id': f"HT-{random.randint(1000, 9999)}",
                'username': f"admin_{random.choice(['backup', 'temp', 'test', 'dev'])}{random.randint(1,999)}",
                'password': self.generate_fake_password(),
                'service': random.choice(['ssh', 'ftp', 'mysql', 'web']),
                'location': random.choice([
                    '/etc/backup/credentials.txt',
                    '/home/user/.config/secret.json',
                    '/var/www/html/config.php.bak',
                    '/root/.aws/credentials'
                ]),
                'triggered': False
            }
            tokens.append(token)
        return tokens
    
    def generate_fake_password(self):
        """Generate realistic fake password"""
        patterns = [
            lambda: f"P@ssw0rd{random.randint(1,999)}",
            lambda: f"admin{random.randint(100,999)}!",
            lambda: f"root{random.randint(1000,9999)}",
            lambda: ''.join(random.choices(string.ascii_letters + string.digits, k=12)),
            lambda: f"password{random.randint(1,999)}"
        ]
        return random.choice(patterns)()
    
    def create_fake_services(self):
        """Create fake service banners"""
        return {
            'ssh': {
                'banner': 'SSH-2.0-OpenSSH_7.9p1 Ubuntu-10',
                'version': '7.9',
                'vulnerabilities': ['CVE-2018-15473', 'CVE-2016-6210']
            },
            'ftp': {
                'banner': '220 (vsFTPd 3.0.3)',
                'version': '3.0.3',
                'vulnerabilities': ['CVE-2011-0762', 'CVE-2015-1419']
            },
            'http': {
                'banner': 'Apache/2.4.29 (Ubuntu)',
                'version': '2.4.29',
                'vulnerabilities': ['CVE-2017-15715', 'CVE-2018-1312']
            },
            'mysql': {
                'banner': "mysql_native_password",
                'version': '5.7.30',
                'vulnerabilities': ['CVE-2016-6662', 'CVE-2017-15365']
            }
        }
    
    def create_breadcrumbs(self):
        """Create fake breadcrumbs leading to honeypot"""
        return [
            {
                'type': 'config_file',
                'path': '/tmp/.backup_config',
                'content': 'db_host=192.168.1.100\ndb_user=backup_admin\ndb_pass=Backup123!'
            },
            {
                'type': 'history_file',
                'path': '/home/user/.bash_history',
                'content': 'ssh root@192.168.1.200\nmysql -u admin -pSuperSecret\ncat /etc/shadow'
            },
            {
                'type': 'note_file',
                'path': '/root/notes.txt',
                'content': 'TODO: Move production DB to 10.0.0.50 with credentials admin:Admin123!'
            },
            {
                'type': 'process_list',
                'name': 'mysql',
                'pid': random.randint(1000, 9999),
                'cmdline': '/usr/sbin/mysqld --basedir=/usr --datadir=/var/lib/mysql'
            }
        ]
    
    def deploy_breadcrumbs(self, target_path):
        """Deploy breadcrumbs to filesystem"""
        import os
        
        for crumb in self.breadcrumbs:
            try:
                if crumb['type'] in ['config_file', 'history_file', 'note_file']:
                    # Create fake file
                    filepath = crumb['path']
                    os.makedirs(os.path.dirname(filepath), exist_ok=True)
                    with open(filepath, 'w') as f:
                        f.write(crumb['content'])
                    self.logger.info(f"Breadcrumb deployed: {filepath}")
            except Exception as e:
                self.logger.error(f"Failed to deploy breadcrumb: {e}")
    
    def check_honeytoken_triggered(self, username, password):
        """Check if credentials match any honeytokens"""
        for token in self.honeytokens:
            if token['username'] == username and token['password'] == password:
                if not token['triggered']:
                    token['triggered'] = True
                    return {
                        'triggered': True,
                        'token_id': token['id'],
                        'service': token['service'],
                        'location': token['location']
                    }
        return {'triggered': False}
    
    def generate_fake_response(self, service, command):
        """Generate fake command responses"""
        responses = {
            'ssh': {
                'ls': 'Documents  Downloads  Pictures  config.php  .bashrc\n',
                'whoami': 'root\n',
                'id': 'uid=0(root) gid=0(root) groups=0(root)\n',
                'pwd': '/root\n',
                'uname -a': 'Linux ubuntu 5.4.0-26-generic #30-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n'
            },
            'ftp': {
                'LIST': 'drwxr-xr-x 2 ftp ftp 4096 Jan 1 10:00 documents\n-rw-r--r-- 1 ftp ftp 1024 Jan 1 10:00 backup.zip\n',
                'PWD': '257 "/" is current directory\n'
            }
        }
        
        if service in responses and command in responses[service]:
            return responses[service][command]
        return f"Command not found: {command}\n"
    
    def get_service_banner(self, service):
        """Get fake service banner"""
        if service in self.fake_services:
            return self.fake_services[service]['banner']
        return f"Welcome to {service} service\r\n"