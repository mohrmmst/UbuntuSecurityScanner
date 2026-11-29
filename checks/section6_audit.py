# checks/section6_audit.py
from .base_check import BaseCheck, CheckStatus, Severity

class AuditCheck(BaseCheck):
    """بررسی‌های بخش ۶: Auditd و مانیتورینگ"""
    
    def run(self) -> list:
        results = []
        
        # چک ۵۱: نصب و فعال‌سازی auditd
        results.append(self.check_auditd_installed())
        
        # چک ۵۲: قوانین پایش
        results.append(self.check_audit_rules())
        
        # چک ۵۳: پایش اجرای sudo
        results.append(self.check_audit_sudo())
        
        # چک ۵۴: max_log_file_action و قفل قوانین
        results.append(self.check_audit_config())
        
        # چک ۵۵: ارسال لاگ به سرور خارجی
        results.append(self.check_remote_logging())
        
        # چک ۵۶: journald persistent
        results.append(self.check_journald_persistent())
        
        # چک ۵۷: محدودسازی دسترسی /var/log
        results.append(self.check_var_log_permissions())
        
        # چک ۵۸: پیکربندی logrotate
        results.append(self.check_logrotate())
        
        # چک ۵۹: پایش تغییرات فایل‌های حیاتی
        results.append(self.check_critical_files_monitoring())
        
        # چک ۶۰: فعال‌سازی auditctl -e 2
        results.append(self.check_auditctl_immutable())
        
        return results
    
    def check_auditd_installed(self):
        """مورد ۵۱: نصب و فعال‌سازی auditd"""
        # بررسی نصب
        installed = self._exec("dpkg -l auditd 2>/dev/null | grep '^ii'")
        
        if not installed:
            return self._make_result(
                id='AUD-051',
                category='Auditd',
                title='نصب و فعال‌سازی auditd',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='auditd نصب نیست',
                evidence='Package not installed',
                recommendation='پکیج auditd را نصب کنید: apt install auditd audispd-plugins',
                technical='auditd not installed',
                weight=8
            )
        
        # بررسی سرویس
        service = self._exec("systemctl is-active auditd 2>/dev/null")
        
        if service and 'active' in service:
            return self._make_result(
                id='AUD-051',
                category='Auditd',
                title='نصب و فعال‌سازی auditd',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='auditd نصب و فعال است',
                evidence='auditd installed and active',
                recommendation='تنظیمات صحیح است',
                technical='auditd installed and running',
                weight=8
            )
        else:
            return self._make_result(
                id='AUD-051',
                category='Auditd',
                title='نصب و فعال‌سازی auditd',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='auditd نصب است اما فعال نیست',
                evidence='auditd installed but not active',
                recommendation='auditd را فعال کنید: systemctl enable auditd && systemctl start auditd',
                technical='auditd installed but inactive',
                weight=8
            )
    
    def check_audit_rules(self):
        rules = self._exec('auditctl -l', need_sudo=True)
        needed = ['/etc/passwd','/etc/shadow','/etc/sudoers','adjtimex','sethostname','init_module']
        missing = [value for value in needed if value not in rules]
        return self.verdict('AUD-052', CheckStatus.WARNING if not missing else CheckStatus.FAIL,
            'Missing indicators: '+repr(missing)+'\n'+rules,
            'قوانین فعال فایل‌ها، زمان، شبکه و ماژول‌ها بررسی شد؛ پوشش syscall و معماری نیازمند تطبیق است')
    
    def check_audit_sudo(self):
        """مورد ۵۳: پایش اجرای sudo"""
        rules = self._exec('auditctl -l', need_sudo=True)
        
        if not rules:
            return self._make_result(
                id='AUD-053',
                category='Auditd',
                title='پایش اجرای sudo',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='قوانین audit پیدا نشد',
                evidence='No audit rules found',
                recommendation='قوانین audit را پیکربندی کنید',
                technical='No audit rules',
                weight=8
            )
        
        if '-w /usr/bin/sudo' in rules or '-w /usr/bin/sudoedit' in rules:
            return self._make_result(
                id='AUD-053',
                category='Auditd',
                title='پایش اجرای sudo',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='پایش اجرای sudo فعال است',
                evidence='Audit rules for sudo found',
                recommendation='تنظیمات صحیح است',
                technical='Sudo execution monitoring enabled',
                weight=8
            )
        else:
            return self._make_result(
                id='AUD-053',
                category='Auditd',
                title='پایش اجرای sudo',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='پایش اجرای sudo فعال نیست',
                evidence='No audit rules for sudo',
                recommendation='قوانین audit برای پایش sudo اضافه کنید',
                technical='Sudo monitoring not configured',
                weight=8
            )
    
    def check_audit_config(self):
        config = self._read_file('/etc/audit/auditd.conf') or ''
        state = self._exec('auditctl -s', need_sudo=True)
        good = self._check_config_value(config,'max_log_file_action','keep_logs') and any(line.split() == ['enabled','2'] for line in state.splitlines())
        return self.verdict('AUD-054', CheckStatus.PASS if good else CheckStatus.FAIL,
            'max_log_file_action keep_logs='+str(self._check_config_value(config,'max_log_file_action','keep_logs'))+'\n'+state)
    
    def check_remote_logging(self):
        """مورد ۵۵: ارسال لاگ به سرور خارجی"""
        rsyslog_conf = self._read_file('/etc/rsyslog.conf')
        
        if not rsyslog_conf:
            return self._make_result(
                id='AUD-055',
                category='Auditd',
                title='ارسال لاگ به سرور خارجی',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل rsyslog.conf قابل خواندن نیست',
                evidence='Cannot read /etc/rsyslog.conf',
                recommendation='بررسی دسترسی به /etc/rsyslog.conf',
                technical='Permission denied',
                weight=6
            )
        
        # بررسی وجود سرور لاگ خارجی
        if '@@' in rsyslog_conf or '@' in rsyslog_conf:
            return self._make_result(
                id='AUD-055',
                category='Auditd',
                title='ارسال لاگ به سرور خارجی',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ارسال لاگ به سرور خارجی پیکربندی شده است',
                evidence='Remote logging configured in rsyslog',
                recommendation='تنظیمات صحیح است',
                technical='Remote logging configured',
                weight=6
            )
        else:
            return self._make_result(
                id='AUD-055',
                category='Auditd',
                title='ارسال لاگ به سرور خارجی',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='ارسال لاگ به سرور خارجی پیکربندی نشده است (اختیاری)',
                evidence='No remote logging configuration',
                recommendation='در صورت نیاز، ارسال لاگ به سرور SIEM مانند Wazuh را پیکربندی کنید',
                technical='Remote logging not configured',
                weight=6
            )
    
    def check_journald_persistent(self):
        """مورد ۵۶: journald persistent"""
        journald_conf = self._read_file('/etc/systemd/journald.conf')
        
        if not journald_conf:
            return self._make_result(
                id='AUD-056',
                category='Auditd',
                title='journald persistent',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='فایل journald.conf قابل خواندن نیست',
                evidence='Cannot read /etc/systemd/journald.conf',
                recommendation='بررسی دسترسی به /etc/systemd/journald.conf',
                technical='Permission denied',
                weight=4
            )
        
        if 'Storage=persistent' in journald_conf:
            return self._make_result(
                id='AUD-056',
                category='Auditd',
                title='journald persistent',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='journald در حالت persistent است',
                evidence='Storage=persistent configured',
                recommendation='تنظیمات صحیح است',
                technical='journald persistent enabled',
                weight=4
            )
        else:
            return self._make_result(
                id='AUD-056',
                category='Auditd',
                title='journald persistent',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='journald در حالت persistent نیست',
                evidence='Storage=persistent not configured',
                recommendation='Storage=persistent را به /etc/systemd/journald.conf اضافه کنید',
                technical='journald not persistent',
                weight=4
            )
    
    def check_var_log_permissions(self):
        """مورد ۵۷: محدودسازی دسترسی /var/log"""
        output = self._exec("ls -ld /var/log 2>/dev/null")
        
        if output:
            perms = output.split()[0]
            if 'drwxr-x---' in perms or 'drwx------' in perms:
                return self._make_result(
                    id='AUD-057',
                    category='Auditd',
                    title='محدودسازی دسترسی /var/log',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='دسترسی به /var/log به درستی محدود شده است',
                    evidence=f'Permissions: {perms}',
                    recommendation='تنظیمات صحیح است',
                    technical='/var/log permissions OK',
                    weight=4
                )
            else:
                return self._make_result(
                    id='AUD-057',
                    category='Auditd',
                    title='محدودسازی دسترسی /var/log',
                    status=CheckStatus.FAIL,
                    severity=Severity.MEDIUM,
                    summary=f'دسترسی به /var/log محدود نیست ({perms})',
                    evidence=f'Permissions: {perms}',
                    recommendation='دسترسی به /var/log را به 750 محدود کنید',
                    technical=f'/var/log permissions: {perms}',
                    weight=4
                )
        else:
            return self._make_result(
                id='AUD-057',
                category='Auditd',
                title='محدودسازی دسترسی /var/log',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='نمی‌توان دسترسی به /var/log را بررسی کرد',
                evidence='Cannot access /var/log',
                recommendation='دسترسی به /var/log را به 750 محدود کنید',
                technical='Cannot check /var/log permissions',
                weight=4
            )
    
    def check_logrotate(self):
        """مورد ۵۸: پیکربندی logrotate"""
        logrotate_conf = self._read_file('/etc/logrotate.conf')
        
        if not logrotate_conf:
            return self._make_result(
                id='AUD-058',
                category='Auditd',
                title='پیکربندی logrotate',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='فایل logrotate.conf قابل خواندن نیست',
                evidence='Cannot read /etc/logrotate.conf',
                recommendation='بررسی دسترسی به /etc/logrotate.conf',
                technical='Permission denied',
                weight=4
            )
        
        # بررسی تنظیمات کلیدی
        has_daily = 'daily' in logrotate_conf
        has_rotate = 'rotate' in logrotate_conf
        has_compress = 'compress' in logrotate_conf
        
        if has_daily and has_rotate and has_compress:
            return self._make_result(
                id='AUD-058',
                category='Auditd',
                title='پیکربندی logrotate',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='logrotate به درستی پیکربندی شده است',
                evidence='daily, rotate, compress configured',
                recommendation='تنظیمات صحیح است',
                technical='logrotate configured correctly',
                weight=4
            )
        else:
            missing = []
            if not has_daily:
                missing.append('daily')
            if not has_rotate:
                missing.append('rotate')
            if not has_compress:
                missing.append('compress')
            
            return self._make_result(
                id='AUD-058',
                category='Auditd',
                title='پیکربندی logrotate',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر در logrotate تنظیم نشده‌اند: {", ".join(missing)}',
                evidence=f'Missing: {missing}',
                recommendation=f'{", ".join(missing)} را به /etc/logrotate.conf اضافه کنید',
                technical=f'logrotate issues: {missing}',
                weight=4
            )
    
    def check_critical_files_monitoring(self):
        """مورد ۵۹: پایش تغییرات فایل‌های حیاتی"""
        rules = self._exec('auditctl -l', need_sudo=True)
        
        if not rules:
            return self._make_result(
                id='AUD-059',
                category='Auditd',
                title='پایش تغییرات فایل‌های حیاتی',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='قوانین audit پیدا نشد',
                evidence='No audit rules found',
                recommendation='قوانین audit را پیکربندی کنید',
                technical='No audit rules',
                weight=7
            )
        
        critical_files = ['/etc/passwd', '/etc/group', '/etc/gshadow']
        found_rules = []
        
        for file_path in critical_files:
            if f'-w {file_path}' in rules:
                found_rules.append(file_path)
        
        if len(found_rules) == len(critical_files):
            return self._make_result(
                id='AUD-059',
                category='Auditd',
                title='پایش تغییرات فایل‌های حیاتی',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='پایش فایل‌های حیاتی فعال است',
                evidence=f'Rules found for: {found_rules}',
                recommendation='تنظیمات صحیح است',
                technical='Critical files monitoring enabled',
                weight=7
            )
        else:
            missing = [f for f in critical_files if f not in found_rules]
            return self._make_result(
                id='AUD-059',
                category='Auditd',
                title='پایش تغییرات فایل‌های حیاتی',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'پایش فایل‌های زیر فعال نیست: {", ".join(missing)}',
                evidence=f'Missing rules for: {missing}',
                recommendation=f'قوانین audit را برای {", ".join(missing)} اضافه کنید',
                technical=f'Missing monitoring for: {missing}',
                weight=7
            )
    
    def check_auditctl_immutable(self):
        output = self._exec('auditctl -s', need_sudo=True)
        good = any(line.split() == ['enabled','2'] for line in output.splitlines())
        return self.verdict('AUD-060', CheckStatus.PASS if good else CheckStatus.FAIL, output,
            'وضعیت immutable جاری کرنل بررسی شد')
