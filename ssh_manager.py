# ssh_manager.py
import paramiko
import os
import socket
from typing import Optional, Tuple

class SSHManager:
    """مدیریت اتصال SSH به سرور لینوکسی"""
    
    def __init__(self):
        self.client: Optional[paramiko.SSHClient] = None
        self.sftp: Optional[paramiko.SFTPClient] = None
        self.hostname: str = ""
        self.username: str = ""
        self.is_connected: bool = False
        
    def connect(
        self, 
        hostname: str, 
        port: int, 
        username: str, 
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        timeout: int = 10
    ) -> bool:
        try:
            self.hostname = hostname
            self.username = username
            
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            connect_kwargs = {
                'hostname': hostname,
                'port': int(port),
                'username': username,
                'timeout': timeout,
                'allow_agent': True,
                'look_for_keys': True
            }
            
            if key_path and os.path.exists(key_path):
                key = None
                for key_class in [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.DSSKey, paramiko.ECDSAKey]:
                    try:
                        key = key_class.from_private_key_file(key_path)
                        break
                    except:
                        continue
                if key:
                    connect_kwargs['pkey'] = key
                else:
                    raise ValueError(f"Unable to load SSH key from {key_path}")
            elif password:
                connect_kwargs['password'] = password
            else:
                raise ValueError("Either password or SSH key must be provided")
            
            self.client.connect(**connect_kwargs)
            self.sftp = self.client.open_sftp()
            self.is_connected = True
            return True
            
        except paramiko.AuthenticationException:
            raise Exception("خطا در احراز هویت: نام کاربری یا رمز عبور/کلید SSH اشتباه است")
        except paramiko.SSHException as e:
            raise Exception(f"خطا در اتصال SSH: {str(e)}")
        except socket.error as e:
            raise Exception(f"خطا در اتصال به سرور: {str(e)}")
        except Exception as e:
            raise Exception(f"خطا: {str(e)}")
    
    def execute_command(self, command: str, need_sudo: bool = False, timeout: int = 20) -> Tuple[str, str]:
        if not self.is_connected or not self.client:
            return "", "Not connected"
        
        try:
            if need_sudo:
                sudo_check, _ = self.execute_command("sudo -n true 2>/dev/null && echo 'OK'", timeout=5)
                if 'OK' in sudo_check:
                    command = f"sudo -n {command}"
                else:
                    command = f"echo '' | sudo -S {command} 2>/dev/null"
            
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            output = stdout.read().decode('utf-8', errors='ignore')
            error = stderr.read().decode('utf-8', errors='ignore')
            return output.strip(), error.strip()
        except Exception as e:
            return "", f"Error: {str(e)}"
    
    def read_file(self, remote_path: str, need_sudo: bool = False) -> Optional[str]:
        try:
            if need_sudo:
                temp_file = f"/tmp/{os.path.basename(remote_path)}.tmp"
                self.execute_command(f"sudo cp {remote_path} {temp_file} && sudo chmod 644 {temp_file}", need_sudo=False)
                with self.sftp.open(temp_file, 'r') as f:
                    content = f.read().decode('utf-8', errors='ignore')
                self.execute_command(f"sudo rm -f {temp_file}", need_sudo=False)
                return content
            else:
                with self.sftp.open(remote_path, 'r') as f:
                    return f.read().decode('utf-8', errors='ignore')
        except:
            return None
    
    def file_exists(self, remote_path: str) -> bool:
        try:
            self.sftp.stat(remote_path)
            return True
        except:
            return False
    
    def is_sudo_available(self) -> bool:
        output, error = self.execute_command("sudo -n true 2>/dev/null && echo 'OK'", need_sudo=False)
        return 'OK' in output
    
    def close(self):
        if self.sftp:
            try:
                self.sftp.close()
            except:
                pass
        if self.client:
            try:
                self.client.close()
            except:
                pass
        self.is_connected = False