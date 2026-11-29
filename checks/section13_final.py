# checks/section13_final.py
from .base_check import BaseCheck, CheckStatus, Severity

class FinalCheck(BaseCheck):
    """بررسی‌های بخش ۱۳: ممیزی نهایی"""
    
    def run(self) -> list:
        results = []
        
        # چک ۹۳: اجرای Lynis
        results.append(self.check_lynis())
        
        # چک ۹۴: اجرای OpenSCAP
        results.append(self.check_openscap())
        
        # چک ۹۵: اجرای usg audit
        results.append(self.check_usg())
        
        # چک ۹۶: بررسی CVE با debsecan
        results.append(self.check_debsecan())
        
        # چک ۹۷: نگهداری مستندات baseline
        results.append(self.check_baseline_documentation())
        
        # چک ۹۸: زمان‌بندی بررسی‌های دوره‌ای
        results.append(self.check_scheduled_audits())
        
        # چک ۹۹: تست بازیابی از backup
        results.append(self.check_backup_recovery())
        
        # چک ۱۰۰: مستندسازی استثناها
        results.append(self.check_exceptions_documentation())
        
        return results
    
    def check_lynis(self):
        """مورد ۹۳: اجرای Lynis"""
        lynis = self._exec("which lynis 2>/dev/null")
        
        if lynis:
            return self._make_result(
                id='FIN-093',
                category='ممیزی نهایی',
                title='اجرای Lynis',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='Lynis نصب است',
                evidence='Lynis installed',
                recommendation='به‌طور دوره‌ای lynis را اجرا کنید',
                technical='Lynis installed',
                weight=10
            )
        else:
            return self._make_result(
                id='FIN-093',
                category='ممیزی نهایی',
                title='اجرای Lynis',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='Lynis نصب نیست (توصیه می‌شود)',
                evidence='Lynis not installed',
                recommendation='پکیج lynis را نصب کنید: apt install lynis',
                technical='Lynis not installed',
                weight=10
            )
    
    def check_openscap(self):
        """مورد ۹۴: اجرای OpenSCAP"""
        openscap = self._exec("which oscap 2>/dev/null")
        
        if openscap:
            return self._make_result(
                id='FIN-094',
                category='ممیزی نهایی',
                title='اجرای OpenSCAP',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='OpenSCAP نصب است',
                evidence='OpenSCAP installed',
                recommendation='به‌طور دوره‌ای OpenSCAP را با پروفایل CIS اجرا کنید',
                technical='OpenSCAP installed',
                weight=10
            )
        else:
            return self._make_result(
                id='FIN-094',
                category='ممیزی نهایی',
                title='اجرای OpenSCAP',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='OpenSCAP نصب نیست (توصیه می‌شود)',
                evidence='OpenSCAP not installed',
                recommendation='پکیج openscap-utils را نصب کنید: apt install openscap-utils',
                technical='OpenSCAP not installed',
                weight=10
            )
    
    def check_usg(self):
        """مورد ۹۵: اجرای usg audit"""
        usg = self._exec("which usg 2>/dev/null")
        
        if usg:
            return self._make_result(
                id='FIN-095',
                category='ممیزی نهایی',
                title='اجرای usg audit',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='usg نصب است',
                evidence='usg installed',
                recommendation='به‌طور دوره‌ای usg audit را با پروفایل CIS اجرا کنید',
                technical='usg installed',
                weight=8
            )
        else:
            return self._make_result(
                id='FIN-095',
                category='ممیزی نهایی',
                title='اجرای usg audit',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='usg نصب نیست (اختیاری)',
                evidence='usg not installed',
                recommendation='پکیج usg را نصب کنید: apt install usg',
                technical='usg not installed',
                weight=8
            )
    
    def check_debsecan(self):
        """مورد ۹۶: بررسی CVE با debsecan"""
        debsecan = self._exec("which debsecan 2>/dev/null")
        
        if debsecan:
            return self._make_result(
                id='FIN-096',
                category='ممیزی نهایی',
                title='بررسی CVE با debsecan',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='debsecan نصب است',
                evidence='debsecan installed',
                recommendation='به‌طور دوره‌ای debsecan را برای بررسی CVE اجرا کنید',
                technical='debsecan installed',
                weight=6
            )
        else:
            return self._make_result(
                id='FIN-096',
                category='ممیزی نهایی',
                title='بررسی CVE با debsecan',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='debsecan نصب نیست (اختیاری)',
                evidence='debsecan not installed',
                recommendation='پکیج debsecan را نصب کنید: apt install debsecan',
                technical='debsecan not installed',
                weight=6
            )
    
    def check_baseline_documentation(self):
        """مورد ۹۷: نگهداری مستندات baseline"""
        # بررسی وجود فایل مستندات
        baseline_files = [
            '/root/security_baseline.txt',
            '/etc/security/baseline.txt',
            '/root/hardening_baseline.txt'
        ]
        
        found = False
        for file_path in baseline_files:
            if self._file_exists(file_path):
                found = True
                break
        
        if found:
            return self._make_result(
                id='FIN-097',
                category='ممیزی نهایی',
                title='نگهداری مستندات baseline',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='مستندات baseline وجود دارد',
                evidence='Baseline documentation found',
                recommendation='شواهد اجرای موفق و تاریخ آخرین ممیزی را بررسی کنید؛ وجود ابزار یا فایل، تأیید امنیت نیست',
                technical='Baseline documentation exists',
                weight=4
            )
        else:
            return self._make_result(
                id='FIN-097',
                category='ممیزی نهایی',
                title='نگهداری مستندات baseline',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='مستندات baseline وجود ندارد (توصیه می‌شود)',
                evidence='No baseline documentation found',
                recommendation='یک مستند baseline از تنظیمات امنیتی تهیه کنید',
                technical='Baseline documentation missing',
                weight=4
            )
    
    def check_scheduled_audits(self):
        """مورد ۹۸: زمان‌بندی بررسی‌های دوره‌ای"""
        # بررسی cron jobs مرتبط با امنیت
        cron_jobs = self._exec("crontab -l 2>/dev/null | grep -E '(lynis|openscap|aide|debsecan)'")
        
        if cron_jobs:
            return self._make_result(
                id='FIN-098',
                category='ممیزی نهایی',
                title='زمان‌بندی بررسی‌های دوره‌ای',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='بررسی‌های دوره‌ای زمان‌بندی شده‌اند',
                evidence='Scheduled audits found in cron',
                recommendation='شواهد اجرای موفق و تاریخ آخرین ممیزی را بررسی کنید؛ وجود ابزار یا فایل، تأیید امنیت نیست',
                technical='Periodic audits scheduled',
                weight=4
            )
        else:
            return self._make_result(
                id='FIN-098',
                category='ممیزی نهایی',
                title='زمان‌بندی بررسی‌های دوره‌ای',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='بررسی‌های دوره‌ای زمان‌بندی نشده‌اند (توصیه می‌شود)',
                evidence='No scheduled audits found',
                recommendation='بررسی‌های امنیتی دوره‌ای (حداقل هر ۹۰ روز) را در cron زمان‌بندی کنید',
                technical='No scheduled audits',
                weight=4
            )
    
    def check_backup_recovery(self):
        """مورد ۹۹: تست بازیابی از backup"""
        # بررسی وجود backup
        backup_dirs = [
            '/backup',
            '/var/backups',
            '/root/backup'
        ]
        
        found = False
        for dir_path in backup_dirs:
            output = self._exec(f"ls -la {dir_path} 2>/dev/null | head -5")
            if output:
                found = True
                break
        
        if found:
            return self._make_result(
                id='FIN-099',
                category='ممیزی نهایی',
                title='تست بازیابی از backup',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='فایل‌های backup یافت شد',
                evidence='Backup files found',
                recommendation='به‌طور دوره‌ای بازیابی از backup را تست کنید',
                technical='Backup files exist',
                weight=3
            )
        else:
            return self._make_result(
                id='FIN-099',
                category='ممیزی نهایی',
                title='تست بازیابی از backup',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='هیچ backup یافت نشد (توصیه می‌شود)',
                evidence='No backup files found',
                recommendation='از فایل‌های حیاتی backup تهیه کنید و بازیابی را تست کنید',
                technical='No backup found',
                weight=3
            )
    
    def check_exceptions_documentation(self):
        """مورد ۱۰۰: مستندسازی استثناها"""
        # بررسی وجود فایل استثناها
        exception_files = [
            '/root/security_exceptions.txt',
            '/etc/security/exceptions.txt',
            '/root/exceptions.txt'
        ]
        
        found = False
        for file_path in exception_files:
            if self._file_exists(file_path):
                found = True
                break
        
        if found:
            return self._make_result(
                id='FIN-100',
                category='ممیزی نهایی',
                title='مستندسازی استثناها',
                status=CheckStatus.WARNING,
                severity=Severity.INFO,
                summary='مستندات استثناها وجود دارد',
                evidence='Exceptions documentation found',
                recommendation='شواهد اجرای موفق و تاریخ آخرین ممیزی را بررسی کنید؛ وجود ابزار یا فایل، تأیید امنیت نیست',
                technical='Exceptions documented',
                weight=3
            )
        else:
            return self._make_result(
                id='FIN-100',
                category='ممیزی نهایی',
                title='مستندسازی استثناها',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='مستندات استثناها وجود ندارد (توصیه می‌شود)',
                evidence='No exceptions documentation found',
                recommendation='هرگونه انحراف از baseline را مستند کنید',
                technical='Exceptions not documented',
                weight=3
            )