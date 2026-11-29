# checks/section8_security.py
from .base_check import BaseCheck, CheckStatus, Severity

class SecurityCheck(BaseCheck):
    """بررسی‌های بخش ۸: امنیت سیستم (SUID, Cron)"""
    
    def run(self) -> list:
        results = []
        
        # چک ۶۵: غیرفعال‌سازی core dumps
        results.append(self.check_core_dumps())
        
        # چک ۶۶: شناسایی و حذف SUID/SGID غیرضروری
        results.append(self.check_suid_sgid())
        
        # چک ۶۷: ایجاد cron.allow
        results.append(self.check_cron_allow())
        
        # چک ۶۸: تنظیم دسترسی فایل‌های Cron
        results.append(self.check_cron_permissions())
        
        # چک ۶۹: بررسی crontab کاربران
        results.append(self.check_user_crontabs())
        
        # چک ۷۰: تنظیم ulimit
        results.append(self.check_ulimit())
        
        return results
    
    def check_core_dumps(self):
        """مورد ۶۵: غیرفعال‌سازی core dumps"""
        # بررسی sysctl
        sysctl_output = self._exec("sysctl fs.suid_dumpable 2>/dev/null")
        sysctl_ok = sysctl_output and 'fs.suid_dumpable = 0' in sysctl_output
        
        # بررسی limits.conf
        limits = self._read_file('/etc/security/limits.conf')
        limits_ok = limits and '* hard core 0' in limits
        
        if sysctl_ok and limits_ok:
            return self._make_result(
                id='SEC-065',
                category='امنیت سیستم',
                title='غیرفعال‌سازی core dumps',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='core dumps از طریق sysctl و limits.conf غیرفعال شده است',
                evidence='fs.suid_dumpable=0, * hard core 0',
                recommendation='تنظیمات صحیح است',
                technical='Core dumps disabled',
                weight=7
            )
        else:
            issues = []
            if not sysctl_ok:
                issues.append('fs.suid_dumpable should be 0')
            if not limits_ok:
                issues.append('* hard core 0 should be in limits.conf')
            
            return self._make_result(
                id='SEC-065',
                category='امنیت سیستم',
                title='غیرفعال‌سازی core dumps',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(issues)}',
                evidence=f'Issues: {issues}',
                recommendation='core dumps را از طریق sysctl و limits.conf غیرفعال کنید',
                technical=f'Core dumps issues: {issues}',
                weight=7
            )
    
    def check_suid_sgid(self):
        """مورد ۶۶: شناسایی و حذف SUID/SGID غیرضروری"""
        output = self._exec("find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null | head -20")
        
        if not output:
            return self._make_result(
                id='SEC-066',
                category='امنیت سیستم',
                title='شناسایی و حذف SUID/SGID غیرضروری',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ فایل SUID/SGID یافت نشد',
                evidence='No SUID/SGID files found',
                recommendation='تنظیمات صحیح است',
                technical='No SUID/SGID files',
                weight=8
            )
        
        # لیست فایل‌های SUID/SGID معمولی
        common_suid = ['/usr/bin/passwd', '/usr/bin/sudo', '/usr/bin/mount', '/usr/bin/umount']
        count = len(output.split('\n'))
        
        # بررسی فایل‌های مشکوک
        suspicious = []
        for line in output.split('\n'):
            if line.strip():
                parts = line.split()
                if len(parts) >= 11:
                    file_path = parts[-1]
                    if file_path not in common_suid:
                        suspicious.append(file_path)
        
        if not suspicious:
            return self._make_result(
                id='SEC-066',
                category='امنیت سیستم',
                title='شناسایی و حذف SUID/SGID غیرضروری',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='فایل‌های SUID/SGID معمولی هستند',
                evidence=f'{count} SUID/SGID files found (all common)',
                recommendation='تنظیمات صحیح است',
                technical='SUID/SGID files are common',
                weight=8
            )
        else:
            return self._make_result(
                id='SEC-066',
                category='امنیت سیستم',
                title='شناسایی و حذف SUID/SGID غیرضروری',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary=f'فایل‌های SUID/SGID مشکوک یافت شد: {len(suspicious)}',
                evidence=f'Suspicious files: {suspicious[:5]}',
                recommendation='فایل‌های SUID/SGID غیرضروری را بررسی و حذف کنید',
                technical=f'{len(suspicious)} suspicious SUID/SGID files',
                weight=8
            )
    
    def check_cron_allow(self):
        """مورد ۶۷: ایجاد cron.allow"""
        # بررسی وجود cron.allow
        cron_allow = self._file_exists('/etc/cron.allow')
        
        if cron_allow:
            return self._make_result(
                id='SEC-067',
                category='امنیت سیستم',
                title='ایجاد cron.allow',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='/etc/cron.allow وجود دارد',
                evidence='/etc/cron.allow exists',
                recommendation='تنظیمات صحیح است',
                technical='cron.allow exists',
                weight=5
            )
        else:
            # بررسی cron.deny
            cron_deny = self._file_exists('/etc/cron.deny')
            
            if cron_deny:
                return self._make_result(
                    id='SEC-067',
                    category='امنیت سیستم',
                    title='ایجاد cron.allow',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='/etc/cron.deny وجود دارد (استفاده از cron.allow توصیه می‌شود)',
                    evidence='/etc/cron.deny exists, no cron.allow',
                    recommendation='/etc/cron.allow را ایجاد کرده و /etc/cron.deny را حذف کنید',
                    technical='cron.deny used instead of cron.allow',
                    weight=5
                )
            else:
                return self._make_result(
                    id='SEC-067',
                    category='امنیت سیستم',
                    title='ایجاد cron.allow',
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    summary='نه cron.allow و نه cron.deny وجود ندارد',
                    evidence='No cron.allow or cron.deny',
                    recommendation='/etc/cron.allow را ایجاد کنید',
                    technical='No cron access control',
                    weight=5
                )
    
    def check_cron_permissions(self):
        """مورد ۶۸: تنظیم دسترسی فایل‌های Cron"""
        files = ['/etc/crontab', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly']
        issues = []
        
        for file_path in files:
            output = self._exec(f"ls -l {file_path} 2>/dev/null | awk '{{print $1}}'")
            if output:
                perms = output.strip()
                # بررسی اینکه فایل فقط توسط root قابل دسترسی است
                if 'rw' in perms and 'r' in perms[-1:]:
                    issues.append(f'{file_path}: {perms}')
        
        if not issues:
            return self._make_result(
                id='SEC-068',
                category='امنیت سیستم',
                title='تنظیم دسترسی فایل‌های Cron',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='دسترسی فایل‌های cron به درستی محدود شده است',
                evidence='All cron files have correct permissions',
                recommendation='تنظیمات صحیح است',
                technical='Cron files permissions OK',
                weight=5
            )
        else:
            return self._make_result(
                id='SEC-068',
                category='امنیت سیستم',
                title='تنظیم دسترسی فایل‌های Cron',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'دسترسی فایل‌های cron نیاز به اصلاح دارد',
                evidence=f'Issues: {issues}',
                recommendation='دسترسی فایل‌های cron را به 600 یا 640 محدود کنید',
                technical=f'Cron permissions issues: {issues}',
                weight=5
            )
    
    def check_user_crontabs(self):
        """مورد ۶۹: بررسی crontab کاربران"""
        # بررسی crontab کاربران غیر root
        users = self._exec("ls /var/spool/cron/crontabs/ 2>/dev/null")
        
        if not users:
            return self._make_result(
                id='SEC-069',
                category='امنیت سیستم',
                title='بررسی crontab کاربران',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ crontab برای کاربران غیر root وجود ندارد',
                evidence='No user crontabs found',
                recommendation='تنظیمات صحیح است',
                technical='No user crontabs',
                weight=6
            )
        
        # بررسی crontab کاربران
        user_list = users.split('\n')
        suspicious = []
        
        for user in user_list:
            if user and user not in ['root']:
                crontab = self._read_file(f'/var/spool/cron/crontabs/{user}')
                if crontab:
                    # بررسی دستورات مشکوک
                    suspicious_commands = ['wget', 'curl', 'nc', 'ncat', 'bash -i']
                    for cmd in suspicious_commands:
                        if cmd in crontab:
                            suspicious.append(f'{user}: {cmd}')
        
        if not suspicious:
            return self._make_result(
                id='SEC-069',
                category='امنیت سیستم',
                title='بررسی crontab کاربران',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='crontab کاربران غیر root بررسی شد و مشکلی یافت نشد',
                evidence=f'Users: {user_list}',
                recommendation='تنظیمات صحیح است',
                technical='User crontabs checked',
                weight=6
            )
        else:
            return self._make_result(
                id='SEC-069',
                category='امنیت سیستم',
                title='بررسی crontab کاربران',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary=f'دستورات مشکوک در crontab کاربران یافت شد: {suspicious}',
                evidence=f'Suspicious: {suspicious}',
                recommendation='crontab کاربران را بررسی و دستورات مشکوک را حذف کنید',
                technical=f'Suspicious commands found: {suspicious}',
                weight=6
            )
    
    def check_ulimit(self):
        """مورد ۷۰: تنظیم ulimit"""
        limits = self._read_file('/etc/security/limits.conf')
        
        if not limits:
            return self._make_result(
                id='SEC-070',
                category='امنیت سیستم',
                title='تنظیم ulimit',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='فایل limits.conf قابل خواندن نیست',
                evidence='Cannot read /etc/security/limits.conf',
                recommendation='بررسی دسترسی به /etc/security/limits.conf',
                technical='Permission denied',
                weight=5
            )
        
        # بررسی تنظیمات ulimit
        has_nofile = '* hard nofile' in limits or '* soft nofile' in limits
        has_nproc = '* hard nproc' in limits or '* soft nproc' in limits
        
        if has_nofile and has_nproc:
            return self._make_result(
                id='SEC-070',
                category='امنیت سیستم',
                title='تنظیم ulimit',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ulimit به درستی پیکربندی شده است',
                evidence='nofile and nproc limits configured',
                recommendation='تنظیمات صحیح است',
                technical='ulimit configured',
                weight=5
            )
        else:
            missing = []
            if not has_nofile:
                missing.append('nofile')
            if not has_nproc:
                missing.append('nproc')
            
            return self._make_result(
                id='SEC-070',
                category='امنیت سیستم',
                title='تنظیم ulimit',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر در ulimit تنظیم نشده‌اند: {", ".join(missing)}',
                evidence=f'Missing: {missing}',
                recommendation=f'حدود {", ".join(missing)} را در /etc/security/limits.conf تنظیم کنید',
                technical=f'ulimit issues: {missing}',
                weight=5
            )