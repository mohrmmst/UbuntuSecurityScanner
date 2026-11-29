# scanner_engine.py
import threading
import time
from typing import List, Callable, Optional  # ← این خط را اضافه کنید

from checks.base_check import CheckResult
from checks.section1_updates import UpdatesCheck
from checks.section2_users import UsersCheck
from checks.section3_ssh import SSHCheck
from checks.section4_network import NetworkCheck
from checks.section5_filesystem import FileSystemCheck
from checks.section6_audit import AuditCheck
from checks.section7_apparmor import AppArmorCheck
from checks.section8_security import SecurityCheck
from checks.section9_services import ServicesCheck
from checks.section10_advanced import AdvancedCheck
from checks.section11_crypto import CryptoCheck
from checks.section12_docker import DockerCheck
from checks.section13_final import FinalCheck

from ssh_manager import SSHManager


class ScannerEngine:
    """موتور اصلی اسکن امنیتی"""
    
    def __init__(
        self,
        ssh_manager: SSHManager,
        progress_callback: Optional[Callable[[int], None]] = None,
        status_callback: Optional[Callable[[str], None]] = None,
        result_callback: Optional[Callable[[CheckResult], None]] = None
    ):
        self.ssh = ssh_manager
        self.progress_callback = progress_callback or (lambda x: None)
        self.status_callback = status_callback or (lambda x: None)
        self.result_callback = result_callback or (lambda x: None)
        self.results: List[CheckResult] = []
        self.is_running = False
        self.should_stop = False
    
    def run_full_scan(self) -> List[CheckResult]:
        """اجرای اسکن کامل ۱۰۰ آیتم"""
        self.is_running = True
        self.should_stop = False
        self.results = []
        
        # تعریف بخش‌های اسکن
        sections = [
            ("به‌روزرسانی و مدیریت پکیج", UpdatesCheck, 4),
            ("مدیریت کاربران و احراز هویت", UsersCheck, 13),
            ("سخت‌سازی SSH", SSHCheck, 10),
            ("فایروال و امنیت شبکه", NetworkCheck, 10),
            ("سیستم‌فایل و Kernel", FileSystemCheck, 12),
            ("Auditd و مانیتورینگ", AuditCheck, 10),
            ("AppArmor و یکپارچگی فایل", AppArmorCheck, 4),
            ("امنیت سیستم (SUID, Cron)", SecurityCheck, 6),
            ("بوت و سرویس‌ها", ServicesCheck, 9),
            ("امنیت شبکه پیشرفته", AdvancedCheck, 5),
            ("رمزگذاری و گواهی‌نامه", CryptoCheck, 4),
            ("Docker و کانتینرها", DockerCheck, 4),
            ("ممیزی نهایی", FinalCheck, 8)
        ]
        
        total_sections = len(sections)
        processed = 0
        
        self.status_callback("شروع اسکن امنیتی...")
        
        for section_name, CheckClass, item_count in sections:
            if self.should_stop:
                break
                
            self.status_callback(f"در حال بررسی: {section_name} ({item_count} آیتم)")
            
            try:
                # اجرای چک‌های این بخش
                check_instance = CheckClass(self.ssh)
                section_results = check_instance.run()
                
                # ذخیره نتایج
                for result in section_results:
                    self.results.append(result)
                    if self.result_callback:
                        self.result_callback(result)
                
                # به‌روزرسانی پیشرفت
                processed += 1
                progress = int((processed / total_sections) * 100)
                self.progress_callback(progress)
                
            except Exception as e:
                self.status_callback(f"خطا در بررسی {section_name}: {str(e)}")
                continue
        
        self.is_running = False
        self.progress_callback(100)
        self.status_callback("اسکن کامل شد")
        
        return self.results
    
    def stop_scan(self):
        """توقف اسکن"""
        self.should_stop = True
        self.status_callback("اسکن متوقف شد")
    
    def get_results_by_status(self, status) -> List[CheckResult]:
        """دریافت نتایج بر اساس وضعیت"""
        from checks.base_check import CheckStatus
        return [r for r in self.results if r.status == status]
    
    def get_results_by_severity(self, severity) -> List[CheckResult]:
        """دریافت نتایج بر اساس شدت"""
        from checks.base_check import Severity
        return [r for r in self.results if r.severity == severity]
    
    def get_failed_count(self) -> int:
        """تعداد موارد FAIL"""
        from checks.base_check import CheckStatus
        return len(self.get_results_by_status(CheckStatus.FAIL))
    
    def get_pass_count(self) -> int:
        """تعداد موارد PASS"""
        from checks.base_check import CheckStatus
        return len(self.get_results_by_status(CheckStatus.PASS))
    
    def get_warning_count(self) -> int:
        """تعداد موارد WARNING"""
        from checks.base_check import CheckStatus
        return len(self.get_results_by_status(CheckStatus.WARNING))