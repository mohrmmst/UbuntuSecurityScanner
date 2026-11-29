# checks/base_check.py
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

class CheckStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    INFO = "INFO"
    NA = "NA"

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

@dataclass
class CheckResult:
    id: str
    category: str
    title: str
    status: CheckStatus
    severity: Severity
    summary: str
    evidence: str
    recommendation: str
    technical: str
    weight: int

class BaseCheck:
    """کلاس پایه با تایم‌اوت کوتاه"""
    
    COMMAND_TIMEOUT = 15  # تایم‌اوت ۱۵ ثانیه
    
    def __init__(self, ssh_manager):
        self.ssh = ssh_manager
        self.results = []
    
    def _exec(self, command: str, need_sudo: bool = False, timeout: int = 15) -> str:
        """اجرای دستور با تایم‌اوت محدود"""
        try:
            output, error = self.ssh.execute_command(
                command, 
                need_sudo=need_sudo, 
                timeout=timeout or self.COMMAND_TIMEOUT
            )
            return output
        except Exception as e:
            return f"ERROR: {str(e)}"
    
    def _read_file(self, path: str, need_sudo: bool = False, timeout: int = 10) -> Optional[str]:
        """خواندن فایل با تایم‌اوت محدود"""
        try:
            return self.ssh.read_file(path, need_sudo=need_sudo)
        except Exception:
            return None
    
    def _file_exists(self, path: str) -> bool:
        """بررسی وجود فایل با تایم‌اوت محدود"""
        try:
            return self.ssh.file_exists(path)
        except Exception:
            return False
    
    def _make_result(self, id: str, category: str, title: str, status: CheckStatus,
                     severity: Severity, summary: str, evidence: str,
                     recommendation: str, technical: str, weight: int) -> CheckResult:
        return CheckResult(
            id=id, category=category, title=title,
            status=status, severity=severity,
            summary=summary, evidence=evidence,
            recommendation=recommendation,
            technical=technical, weight=weight
        )