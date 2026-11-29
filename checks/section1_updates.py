# checks/section1_updates.py
from .base_check import BaseCheck, CheckStatus, Severity

class UpdatesCheck(BaseCheck):
    """بررسی‌های بخش ۱: به‌روزرسانی و مدیریت پکیج"""
    
    def run(self) -> list:
        """اجرای تمام چک‌های بخش ۱"""
        results = []
        
        # چک ۱: فعال‌سازی unattended-upgrades
        results.append(self.check_unattended_upgrades())
        
        # چک ۲: تنظیم APT Periodic
        results.append(self.check_apt_periodic())
        
        # چک ۳: حذف پکیج‌های منسوخ
        results.append(self.check_obsolete_packages())
        
        # چک ۴: حذف پکیج‌های اضافی
        results.append(self.check_autoremove())
        
        return results
    
    def check_unattended_upgrades(self):
        """مورد ۱: فعال‌سازی unattended-upgrades"""
        config = self._read_file('/etc/apt/apt.conf.d/20auto-upgrades')
        
        if not config:
            return self._make_result(
                id='UPD-001',
                category='به‌روزرسانی',
                title='فعال‌سازی به‌روزرسانی خودکار',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='فایل 20auto-upgrades یافت نشد',
                evidence='File not found: /etc/apt/apt.conf.d/20auto-upgrades',
                recommendation='پکیج unattended-upgrades را نصب و تنظیم کنید',
                technical='Missing configuration file',
                weight=8
            )
        
        if 'Unattended-Upgrade "1"' in config or 'Unattended-Upgrade "true"' in config:
            return self._make_result(
                id='UPD-001',
                category='به‌روزرسانی',
                title='فعال‌سازی به‌روزرسانی خودکار',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='به‌روزرسانی خودکار فعال است',
                evidence='Unattended-Upgrade is enabled',
                recommendation='در حال حاضر فعال است - نیازی به تغییر نیست',
                technical='unattended-upgrades enabled',
                weight=8
            )
        else:
            return self._make_result(
                id='UPD-001',
                category='به‌روزرسانی',
                title='فعال‌سازی به‌روزرسانی خودکار',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='به‌روزرسانی خودکار غیرفعال است',
                evidence='Unattended-Upgrade is not enabled',
                recommendation='Unattended-Upgrade را فعال کنید',
                technical='unattended-upgrades disabled',
                weight=8
            )
    
    def check_apt_periodic(self):
        """مورد ۲: تنظیم APT Periodic"""
        config = self._read_file('/etc/apt/apt.conf.d/20auto-upgrades')
        
        if not config:
            return self._make_result(
                id='UPD-002',
                category='به‌روزرسانی',
                title='تنظیم APT Periodic',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='فایل 20auto-upgrades یافت نشد',
                evidence='File not found',
                recommendation='فایل 20auto-upgrades را ایجاد و تنظیم کنید',
                technical='Missing configuration',
                weight=6
            )
        
        if 'APT::Periodic::Unattended-Upgrade "1"' in config:
            return self._make_result(
                id='UPD-002',
                category='به‌روزرسانی',
                title='تنظیم APT Periodic',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تنظیم APT Periodic صحیح است',
                evidence='APT::Periodic::Unattended-Upgrade "1"',
                recommendation='تنظیمات صحیح است',
                technical='APT Periodic configured correctly',
                weight=6
            )
        else:
            return self._make_result(
                id='UPD-002',
                category='به‌روزرسانی',
                title='تنظیم APT Periodic',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='تنظیم APT Periodic صحیح نیست',
                evidence=f'Current config: {config[:200]}...',
                recommendation='APT::Periodic::Unattended-Upgrade را روی "1" تنظیم کنید',
                technical='APT Periodic misconfigured',
                weight=6
            )
    
    def check_obsolete_packages(self):
        """مورد ۳: حذف پکیج‌های منسوخ"""
        obsolete_packages = ['telnet', 'rsh', 'nis', 'tftp', 'talk', 'xinetd']
        installed = []
        
        for pkg in obsolete_packages:
            output = self._exec(f"dpkg -l {pkg} 2>/dev/null | grep '^ii'")
            if output:
                installed.append(pkg)
        
        if not installed:
            return self._make_result(
                id='UPD-003',
                category='به‌روزرسانی',
                title='حذف پکیج‌های منسوخ',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='پکیج‌های منسوخ نصب نیستند',
                evidence='No obsolete packages found',
                recommendation='همچنان غیرفعال نگه دارید',
                technical='No obsolete packages installed',
                weight=10
            )
        else:
            return self._make_result(
                id='UPD-003',
                category='به‌روزرسانی',
                title='حذف پکیج‌های منسوخ',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'پکیج‌های منسوخ نصب هستند: {", ".join(installed)}',
                evidence=f'Installed: {installed}',
                recommendation=f'پکیج‌های {", ".join(installed)} را حذف کنید: apt remove {", ".join(installed)}',
                technical=f'Obsolete packages: {installed}',
                weight=10
            )
    
    def check_autoremove(self):
        """مورد ۴: حذف پکیج‌های اضافی"""
        output = self._exec("apt-get --dry-run autoremove 2>/dev/null | grep '^Remv' | wc -l")
        
        try:
            count = int(output.strip() or 0)
        except:
            count = 0
        
        if count == 0:
            return self._make_result(
                id='UPD-004',
                category='به‌روزرسانی',
                title='حذف پکیج‌های اضافی',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='پکیج‌های اضافی وجود ندارند',
                evidence='No packages to autoremove',
                recommendation='سیستم تمیز است',
                technical='0 packages to autoremove',
                weight=5
            )
        else:
            return self._make_result(
                id='UPD-004',
                category='به‌روزرسانی',
                title='حذف پکیج‌های اضافی',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary=f'{count} پکیج اضافی برای حذف وجود دارد',
                evidence=f'{count} packages can be autoremoved',
                recommendation=f'apt autoremove را اجرا کنید تا {count} پکیج اضافی حذف شوند',
                technical=f'{count} packages to autoremove',
                weight=5
            )