# checks/section7_apparmor.py
from .base_check import BaseCheck, CheckStatus, Severity

class AppArmorCheck(BaseCheck):
    """بررسی‌های بخش ۷: AppArmor و یکپارچگی فایل"""
    
    def run(self) -> list:
        results = []
        
        # چک ۶۱: فعال‌سازی apparmor
        results.append(self.check_apparmor_enabled())
        
        # چک ۶۲: نصب و پیکربندی aide
        results.append(self.check_aide())
        
        # چک ۶۳: عدم وجود پروفایل در حالت complain
        results.append(self.check_apparmor_complain())
        
        # چک ۶۴: نگهداری baseline از aide
        results.append(self.check_aide_baseline())
        
        return results
    
    def check_apparmor_enabled(self):
        """مورد ۶۱: فعال‌سازی apparmor"""
        # بررسی نصب
        installed = self._exec("dpkg -l apparmor 2>/dev/null | grep '^ii'")
        
        if not installed:
            return self._make_result(
                id='APP-061',
                category='AppArmor',
                title='فعال‌سازی apparmor',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='apparmor نصب نیست',
                evidence='Package not installed',
                recommendation='پکیج apparmor را نصب کنید: apt install apparmor apparmor-utils',
                technical='apparmor not installed',
                weight=10
            )
        
        # بررسی فعال بودن
        output = self._exec("aa-status 2>/dev/null | head -5")
        
        if output and 'apparmor module is loaded' in output:
            return self._make_result(
                id='APP-061',
                category='AppArmor',
                title='فعال‌سازی apparmor',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='apparmor نصب و فعال است',
                evidence='apparmor module loaded',
                recommendation='تنظیمات صحیح است',
                technical='apparmor enabled',
                weight=10
            )
        else:
            return self._make_result(
                id='APP-061',
                category='AppArmor',
                title='فعال‌سازی apparmor',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='apparmor نصب است اما فعال نیست',
                evidence='apparmor not active',
                recommendation='apparmor را فعال کنید: systemctl enable apparmor && systemctl start apparmor',
                technical='apparmor inactive',
                weight=10
            )
    
    def check_aide(self):
        """مورد ۶۲: نصب و پیکربندی aide"""
        installed = self._exec("dpkg -l aide 2>/dev/null | grep '^ii'")
        
        if not installed:
            return self._make_result(
                id='APP-062',
                category='AppArmor',
                title='نصب و پیکربندی aide',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='aide نصب نیست (اختیاری)',
                evidence='Package not installed',
                recommendation='پکیج aide را نصب کنید: apt install aide',
                technical='aide not installed',
                weight=8
            )
        
        # بررسی فایل کانفیگ
        aide_conf = self._read_file('/etc/aide/aide.conf')
        
        if aide_conf:
            return self._make_result(
                id='APP-062',
                category='AppArmor',
                title='نصب و پیکربندی aide',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='aide نصب و پیکربندی شده است',
                evidence='aide installed and configured',
                recommendation='تنظیمات صحیح است',
                technical='aide installed and configured',
                weight=8
            )
        else:
            return self._make_result(
                id='APP-062',
                category='AppArmor',
                title='نصب و پیکربندی aide',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='aide نصب است اما پیکربندی نشده',
                evidence='aide installed but not configured',
                recommendation='aide را با aideinit پیکربندی کنید',
                technical='aide not configured',
                weight=8
            )
    
    def check_apparmor_complain(self):
        """مورد ۶۳: عدم وجود پروفایل در حالت complain"""
        output = self._exec("aa-status 2>/dev/null | grep -E '([0-9]+) profiles are in complain mode'")
        
        if not output:
            return self._make_result(
                id='APP-063',
                category='AppArmor',
                title='عدم وجود پروفایل در حالت complain',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='نمی‌توان وضعیت apparmor را بررسی کرد',
                evidence='Cannot check apparmor status',
                recommendation='بررسی وضعیت apparmor با aa-status',
                technical='Cannot check apparmor status',
                weight=8
            )
        
        import re
        match = re.search(r'(\d+) profiles are in complain mode', output)
        
        if match:
            count = int(match.group(1))
            if count == 0:
                return self._make_result(
                    id='APP-063',
                    category='AppArmor',
                    title='عدم وجود پروفایل در حالت complain',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='هیچ پروفایلی در حالت complain نیست',
                    evidence='0 profiles in complain mode',
                    recommendation='تنظیمات صحیح است',
                    technical='No apparmor profiles in complain mode',
                    weight=8
                )
            else:
                return self._make_result(
                    id='APP-063',
                    category='AppArmor',
                    title='عدم وجود پروفایل در حالت complain',
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    summary=f'{count} پروفایل در حالت complain هستند',
                    evidence=f'{count} profiles in complain mode',
                    recommendation='پروفایل‌های apparmor را با aa-enforce به حالت enforce تغییر دهید',
                    technical=f'{count} profiles in complain mode',
                    weight=8
                )
        else:
            return self._make_result(
                id='APP-063',
                category='AppArmor',
                title='عدم وجود پروفایل در حالت complain',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='وضعیت complain قابل تشخیص نیست',
                evidence='Cannot parse apparmor status',
                recommendation='بررسی دستی وضعیت apparmor',
                technical='Cannot parse apparmor status',
                weight=8
            )
    
    def check_aide_baseline(self):
        """مورد ۶۴: نگهداری baseline از aide"""
        # بررسی وجود فایل baseline
        baseline_files = [
            '/var/lib/aide/aide.db.gz',
            '/var/lib/aide/aide.db.new.gz'
        ]
        
        found = False
        for file_path in baseline_files:
            if self._file_exists(file_path):
                found = True
                break
        
        if found:
            return self._make_result(
                id='APP-064',
                category='AppArmor',
                title='نگهداری baseline از aide',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='baseline از aide وجود دارد',
                evidence='aide database found',
                recommendation='تنظیمات صحیح است',
                technical='aide baseline exists',
                weight=6
            )
        else:
            return self._make_result(
                id='APP-064',
                category='AppArmor',
                title='نگهداری baseline از aide',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='baseline از aide وجود ندارد (اختیاری)',
                evidence='No aide database found',
                recommendation='aide --init را برای ایجاد baseline اجرا کنید',
                technical='aide baseline missing',
                weight=6
            )