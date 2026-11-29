# checks/section2_users.py
from .base_check import BaseCheck, CheckStatus, Severity
import re

class UsersCheck(BaseCheck):
    """بررسی‌های بخش ۲: مدیریت کاربران، احراز هویت و دسترسی"""
    
    def run(self) -> list:
        results = []
        
        # چک ۶: غیرفعال‌سازی ورود مستقیم root
        results.append(self.check_root_login())
        
        # چک ۷: سیاست پسورد در login.defs
        results.append(self.check_password_policy())
        
        # چک ۸: تنظیم umask
        results.append(self.check_umask())
        
        # چک ۹: اعمال faillock
        results.append(self.check_faillock())
        
        # چک ۱۰: نصب libpam-pwquality
        results.append(self.check_pwquality())
        
        # چک ۱۱: محدودسازی su به گروه sudo
        results.append(self.check_su_restriction())
        
        # چک ۱۲: غیرفعال‌سازی ورود root از TTY
        results.append(self.check_securetty())
        
        # چک ۱۳: تنظیم TMOUT برای idle session
        results.append(self.check_tmout())
        
        # چک ۱۴: MFA برای SSH
        results.append(self.check_mfa_ssh())
        
        # چک ۱۵: حذف حساب‌های غیرضروری
        results.append(self.check_unnecessary_accounts())
        
        # چک ۱۶: تنظیم INACTIVE
        results.append(self.check_inactive())
        
        # چک ۱۷: تنظیم SHA_CRYPT_ROUNDS
        results.append(self.check_sha_crypt_rounds())
        
        # چک ۱۸: محدودسازی دسترسی sudo
        results.append(self.check_sudo_restriction())
        
        return results
    
    def check_root_login(self):
        passwd = self._read_file('/etc/passwd') or ''
        root = next((x.split(':') for x in passwd.splitlines() if x.startswith('root:')), None)
        shadow = self._read_file('/etc/shadow', need_sudo=True) or ''
        entry = next((x.split(':') for x in shadow.splitlines() if x.startswith('root:')), None)
        locked = bool(entry and len(entry) > 1 and entry[1].startswith(('!', '*')))
        shell_disabled = bool(root and root[-1] in ('/usr/sbin/nologin','/sbin/nologin','/bin/false'))
        good = locked or shell_disabled
        return self._make_result(id='USR-006', category='کاربران', title='قفل پسورد یا غیرفعال‌سازی shell روت',
            status=CheckStatus.PASS if good else CheckStatus.FAIL, severity=Severity.CRITICAL,
            summary='پسورد root قفل یا shell غیرفعال است' if good else 'قفل حساب root تأیید نشد',
            evidence=f'password_locked={locked}; shell_disabled={shell_disabled}',
            recommendation='قفل پسورد و سیاست ورود SSH را جداگانه بررسی کنید؛ قفل پسورد مانع SSH key نیست',
            technical='Password lock or noninteractive shell; no shadow hashes disclosed', weight=12)
    
    def check_password_policy(self):
        """مورد ۷: تنظیم سیاست پسورد در login.defs"""
        login_defs = self._read_file('/etc/login.defs')
        
        if not login_defs:
            return self._make_result(
                id='USR-007',
                category='کاربران',
                title='سیاست پسورد در login.defs',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='فایل /etc/login.defs قابل خواندن نیست',
                evidence='Cannot read /etc/login.defs',
                recommendation='بررسی دسترسی به /etc/login.defs',
                technical='File not readable',
                weight=8
            )
        
        checks = {
            'PASS_MAX_DAYS': ('90', 'حداکثر عمر پسورد باید ۹۰ روز باشد'),
            'PASS_MIN_DAYS': ('7', 'حداقل فاصله بین تغییر پسورد باید ۷ روز باشد'),
            'PASS_WARN_AGE': ('14', 'هشدار تغییر پسورد باید ۱۴ روز قبل باشد')
        }
        
        failed = []
        for key, (expected, desc) in checks.items():
            match = re.search(fr'^{key}\s+(\d+)', login_defs, re.MULTILINE)
            if match:
                value = int(match.group(1))
                expected_val = int(expected)
                if value != expected_val:
                    failed.append(f"{key}={value} (مقدار صحیح: {expected})")
            else:
                failed.append(f"{key} تنظیم نشده است")
        
        if not failed:
            return self._make_result(
                id='USR-007',
                category='کاربران',
                title='سیاست پسورد در login.defs',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='سیاست پسورد به درستی تنظیم شده است',
                evidence='PASS_MAX_DAYS=90, PASS_MIN_DAYS=7, PASS_WARN_AGE=14',
                recommendation='تنظیمات صحیح است',
                technical='Password policy configured correctly',
                weight=8
            )
        else:
            return self._make_result(
                id='USR-007',
                category='کاربران',
                title='سیاست پسورد در login.defs',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'مشکل در تنظیمات: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation='تنظیمات login.defs را اصلاح کنید',
                technical=f'Password policy misconfigured: {failed}',
                weight=8
            )
    
    def check_umask(self):
        import re
        states = {}
        for filename in ('/etc/profile','/etc/bash.bashrc'):
            content = self._read_file(filename) or ''
            values = re.findall(r'^\s*umask\s+(\d+)\s*(?:#.*)?$',content,re.MULTILINE)
            states[filename] = bool(values) and all(v in ('027','0027') for v in values)
        return self.verdict('USR-008', CheckStatus.PASS if all(states.values()) else CheckStatus.FAIL, repr(states))
    
    def check_faillock(self):
        """مورد ۹: اعمال faillock"""
        # بررسی فایل‌های PAM
        pam_files = ['/etc/pam.d/common-auth', '/etc/pam.d/system-auth']
        faillock_found = False
        
        for file_path in pam_files:
            content = self._read_file(file_path)
            if content and 'pam_faillock.so' in content:
                faillock_found = True
                break
        
        if faillock_found:
            return self._make_result(
                id='USR-009',
                category='کاربران',
                title='اعمال faillock',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='faillock به درستی پیکربندی شده است',
                evidence='pam_faillock.so found in PAM configuration',
                recommendation='تنظیمات صحیح است',
                technical='faillock configured',
                weight=10
            )
        else:
            return self._make_result(
                id='USR-009',
                category='کاربران',
                title='اعمال faillock',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='faillock پیکربندی نشده است',
                evidence='pam_faillock.so not found in PAM configuration',
                recommendation='پکیج libpam-modules را نصب و faillock را در PAM فعال کنید',
                technical='faillock not configured',
                weight=10
            )
    
    def check_pwquality(self):
        """مورد ۱۰: نصب libpam-pwquality"""
        # بررسی نصب پکیج
        output = self._exec("dpkg -l libpam-pwquality 2>/dev/null | grep '^ii'")
        
        if output:
            # بررسی تنظیمات
            common_password = self._read_file('/etc/pam.d/common-password')
            if common_password and 'pam_pwquality.so' in common_password:
                return self._make_result(
                    id='USR-010',
                    category='کاربران',
                    title='نصب libpam-pwquality',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='libpam-pwquality نصب و پیکربندی شده است',
                    evidence='Package installed and configured in PAM',
                    recommendation='تنظیمات صحیح است',
                    technical='pwquality configured',
                    weight=10
                )
            else:
                return self._make_result(
                    id='USR-010',
                    category='کاربران',
                    title='نصب libpam-pwquality',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='libpam-pwquality نصب است اما در PAM پیکربندی نشده',
                    evidence='Package installed but not configured in PAM',
                    recommendation='pam_pwquality.so را به /etc/pam.d/common-password اضافه کنید',
                    technical='pwquality installed but not configured',
                    weight=10
                )
        else:
            return self._make_result(
                id='USR-010',
                category='کاربران',
                title='نصب libpam-pwquality',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='libpam-pwquality نصب نیست',
                evidence='Package not installed',
                recommendation='پکیج libpam-pwquality را نصب کنید',
                technical='pwquality not installed',
                weight=10
            )
    
    def check_su_restriction(self):
        """مورد ۱۱: محدودسازی su به گروه sudo"""
        pam_su = self._read_file('/etc/pam.d/su')
        
        if not pam_su:
            return self._make_result(
                id='USR-011',
                category='کاربران',
                title='محدودسازی su به گروه sudo',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='فایل /etc/pam.d/su موجود نیست',
                evidence='File not found',
                recommendation='فایل /etc/pam.d/su را ایجاد کنید',
                technical='Missing PAM configuration',
                weight=8
            )
        
        if 'auth required pam_wheel.so group=sudo' in pam_su:
            return self._make_result(
                id='USR-011',
                category='کاربران',
                title='محدودسازی su به گروه sudo',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='su محدود به گروه sudo شده است',
                evidence='pam_wheel.so group=sudo configured',
                recommendation='تنظیمات صحیح است',
                technical='su restricted to sudo group',
                weight=8
            )
        else:
            return self._make_result(
                id='USR-011',
                category='کاربران',
                title='محدودسازی su به گروه sudo',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='su محدود به گروه sudo نشده است',
                evidence='pam_wheel.so group=sudo not found',
                recommendation='auth required pam_wheel.so group=sudo را به /etc/pam.d/su اضافه کنید',
                technical='su not restricted',
                weight=8
            )
    
    def check_securetty(self):
        """مورد ۱۲: غیرفعال‌سازی ورود root از TTY"""
        securetty = self._read_file('/etc/securetty')
        
        if not securetty:
            # اگر فایل وجود نداشته باشد، ورود root از TTY فعال است
            return self._make_result(
                id='USR-012',
                category='کاربران',
                title='غیرفعال‌سازی ورود root از TTY',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='/etc/securetty وجود ندارد',
                evidence='File not found',
                recommendation='فایل /etc/securetty را ایجاد کنید',
                technical='securetty missing',
                weight=8
            )
        
        # بررسی اینکه فایل خالی است یا فقط شامل console است
        lines = [l.strip() for l in securetty.split('\n') if l.strip() and not l.startswith('#')]
        
        if len(lines) == 0 or lines == ['console']:
            return self._make_result(
                id='USR-012',
                category='کاربران',
                title='غیرفعال‌سازی ورود root از TTY',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ورود root از TTY غیرفعال است',
                evidence=f'securetty contains only: {lines}',
                recommendation='تنظیمات صحیح است',
                technical='Root TTY login disabled',
                weight=8
            )
        else:
            return self._make_result(
                id='USR-012',
                category='کاربران',
                title='غیرفعال‌سازی ورود root از TTY',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'ورود root از TTY های {", ".join(lines)} فعال است',
                evidence=f'TTYs: {lines}',
                recommendation='فایل /etc/securetty را خالی کنید (به جز console)',
                technical=f'Root login enabled on TTYs: {lines}',
                weight=8
            )
    
    def check_tmout(self):
        """مورد ۱۳: تنظیم TMOUT برای idle session"""
        # بررسی فایل‌های مختلف
        tmout_files = ['/etc/profile.d/tmout.sh', '/etc/profile']
        tmout_found = False
        
        for file_path in tmout_files:
            content = self._read_file(file_path)
            if content and 'TMOUT' in content:
                # بررسی مقدار TMOUT
                match = re.search(r'TMOUT=(\d+)', content)
                if match:
                    tmout_value = int(match.group(1))
                    if tmout_value > 0:
                        tmout_found = True
                        break
        
        if tmout_found:
            return self._make_result(
                id='USR-013',
                category='کاربران',
                title='تنظیم TMOUT برای idle session',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='TMOUT به درستی تنظیم شده است',
                evidence=f'TMOUT configured',
                recommendation='تنظیمات صحیح است',
                technical='TMOUT configured',
                weight=5
            )
        else:
            return self._make_result(
                id='USR-013',
                category='کاربران',
                title='تنظیم TMOUT برای idle session',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='TMOUT تنظیم نشده است',
                evidence='TMOUT not configured',
                recommendation='TMOUT را در /etc/profile.d/tmout.sh تنظیم کنید (مثلاً TMOUT=300)',
                technical='TMOUT not configured',
                weight=5
            )
    
    def check_mfa_ssh(self):
        config = self.effective_ssh()
        pam = self._read_file('/etc/pam.d/sshd') or ''
        active = '\n'.join(line for line in pam.splitlines() if not line.lstrip().startswith('#'))
        methods = config.get('authenticationmethods','')
        good = ('pam_google_authenticator.so' in active and 'nullok' not in active and
                config.get('usepam') == 'yes' and config.get('kbdinteractiveauthentication') == 'yes' and
                all('publickey' in group and 'keyboard-interactive' in group for group in methods.split()) and bool(methods))
        return self.verdict('USR-014', CheckStatus.WARNING if good else CheckStatus.FAIL,
            f'AuthenticationMethods={methods}; PAM Google Authenticator={"pam_google_authenticator.so" in active}',
            'پیکربندی MFA یافت شد؛ ثبت‌نام کاربران و آزمون ورود نیازمند تأیید است' if good else 'MFA اجباری برای SSH تأیید نشد',
            'MFA مبتنی بر PAM به keyboard-interactive نیاز دارد؛ برای مورد ۲۲ استثنای مستند ثبت کنید')
    
    def check_unnecessary_accounts(self):
        passwd = self._read_file('/etc/passwd') or ''
        users = []
        for line in passwd.splitlines():
            fields = line.split(':')
            if len(fields) == 7 and fields[-1] not in ('/usr/sbin/nologin','/sbin/nologin','/bin/false'):
                users.append(fields[0])
        return self.verdict('USR-015', CheckStatus.WARNING, 'Interactive accounts: '+', '.join(users),
            'ضروری بودن حساب‌ها و تاریخ انقضا باید با فهرست کاربران مجاز تطبیق داده شود')
    
    def check_inactive(self):
        """مورد ۱۶: تنظیم INACTIVE"""
        useradd_defaults = self._read_file('/etc/default/useradd')
        
        if not useradd_defaults:
            return self._make_result(
                id='USR-016',
                category='کاربران',
                title='تنظیم INACTIVE',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل /etc/default/useradd موجود نیست',
                evidence='File not found',
                recommendation='فایل /etc/default/useradd را ایجاد کنید',
                technical='Missing useradd config',
                weight=5
            )
        
        if 'INACTIVE=30' in useradd_defaults or 'INACTIVE=35' in useradd_defaults:
            return self._make_result(
                id='USR-016',
                category='کاربران',
                title='تنظیم INACTIVE',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='INACTIVE به درستی تنظیم شده است',
                evidence='INACTIVE=30 found',
                recommendation='تنظیمات صحیح است',
                technical='INACTIVE configured',
                weight=5
            )
        else:
            return self._make_result(
                id='USR-016',
                category='کاربران',
                title='تنظیم INACTIVE',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='INACTIVE تنظیم نشده است',
                evidence='INACTIVE not found or not set to 30',
                recommendation='INACTIVE=30 را به /etc/default/useradd اضافه کنید',
                technical='INACTIVE not configured',
                weight=5
            )
    
    def check_sha_crypt_rounds(self):
        """مورد ۱۷: تنظیم SHA_CRYPT_ROUNDS"""
        login_defs = self._read_file('/etc/login.defs')
        
        if login_defs and 'SHA_CRYPT_ROUNDS' in login_defs:
            match = re.search(r'SHA_CRYPT_ROUNDS\s+(\d+)', login_defs)
            if match:
                rounds = int(match.group(1))
                if rounds >= 5000:
                    return self._make_result(
                        id='USR-017',
                        category='کاربران',
                        title='تنظیم SHA_CRYPT_ROUNDS',
                        status=CheckStatus.PASS,
                        severity=Severity.INFO,
                        summary=f'SHA_CRYPT_ROUNDS به {rounds} تنظیم شده است',
                        evidence=f'SHA_CRYPT_ROUNDS={rounds}',
                        recommendation='تنظیمات صحیح است',
                        technical=f'SHA_CRYPT_ROUNDS={rounds}',
                        weight=4
                    )
                else:
                    return self._make_result(
                        id='USR-017',
                        category='کاربران',
                        title='تنظیم SHA_CRYPT_ROUNDS',
                        status=CheckStatus.WARNING,
                        severity=Severity.LOW,
                        summary=f'SHA_CRYPT_ROUNDS کم است ({rounds})',
                        evidence=f'SHA_CRYPT_ROUNDS={rounds}',
                        recommendation='SHA_CRYPT_ROUNDS را به 5000 یا بیشتر افزایش دهید',
                        technical=f'SHA_CRYPT_ROUNDS={rounds} (recommended: >=5000)',
                        weight=4
                    )
        
        return self._make_result(
            id='USR-017',
            category='کاربران',
            title='تنظیم SHA_CRYPT_ROUNDS',
            status=CheckStatus.FAIL,
            severity=Severity.MEDIUM,
            summary='SHA_CRYPT_ROUNDS تنظیم نشده است',
            evidence='SHA_CRYPT_ROUNDS not found',
            recommendation='SHA_CRYPT_ROUNDS=5000 را به /etc/login.defs اضافه کنید',
            technical='SHA_CRYPT_ROUNDS not configured',
            weight=4
        )
    
    def check_sudo_restriction(self):
        """مورد ۱۸: محدودسازی دسترسی sudo"""
        sudoers = self._read_file('/etc/sudoers', need_sudo=True)
        
        if not sudoers:
            return self._make_result(
                id='USR-018',
                category='کاربران',
                title='محدودسازی دسترسی sudo',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل /etc/sudoers قابل خواندن نیست',
                evidence='Cannot read /etc/sudoers',
                recommendation='بررسی دسترسی به /etc/sudoers',
                technical='Permission denied',
                weight=6
            )
        
        # بررسی NOPASSWD
        if 'NOPASSWD' in sudoers:
            # خطوط NOPASSWD را پیدا کنید
            nopasswd_lines = []
            for line in sudoers.split('\n'):
                if 'NOPASSWD' in line and not line.strip().startswith('#'):
                    nopasswd_lines.append(line.strip())
            
            if nopasswd_lines:
                return self._make_result(
                    id='USR-018',
                    category='کاربران',
                    title='محدودسازی دسترسی sudo',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='NOPASSWD در sudoers یافت شد',
                    evidence=f'NOPASSWD lines: {nopasswd_lines}',
                    recommendation='استفاده از NOPASSWD را محدود کنید و فقط برای موارد ضروری نگه دارید',
                    technical=f'NOPASSWD found in sudoers',
                    weight=6
                )
        
        return self._make_result(
            id='USR-018',
            category='کاربران',
            title='محدودسازی دسترسی sudo',
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            summary='دسترسی sudo به درستی محدود شده است',
            evidence='No NOPASSWD found in sudoers',
            recommendation='تنظیمات صحیح است',
            technical='sudo properly restricted',
            weight=6
        )