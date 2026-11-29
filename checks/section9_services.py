# checks/section9_services.py
from .base_check import BaseCheck, CheckStatus, Severity

class ServicesCheck(BaseCheck):
    """بررسی‌های بخش ۹: بوت و سرویس‌ها"""
    
    def run(self) -> list:
        results = []
        
        # چک ۷۱: رمزگذاری GRUB
        results.append(self.check_grub_password())
        
        # چک ۷۲: غیرفعال‌سازی سرویس‌های غیرضروری
        results.append(self.check_unnecessary_services())
        
        # چک ۷۳: PrivateTmp, NoNewPrivileges, ProtectSystem
        results.append(self.check_service_hardening())
        
        # چک ۷۴: تنظیم NTP امن
        results.append(self.check_ntp())
        
        # چک ۷۵: غیرفعال‌سازی ctrl-alt-del
        results.append(self.check_ctrl_alt_del())
        
        # چک ۷۶: تنظیم GRUB_TIMEOUT
        results.append(self.check_grub_timeout())
        
        # چک ۷۷: غیرفعال‌سازی systemd-coredump
        results.append(self.check_systemd_coredump())
        
        # چک ۷۸: systemd-analyze security
        results.append(self.check_systemd_security())
        
        # چک ۷۹: ProtectHome و ProtectKernelTunables
        results.append(self.check_systemd_protect())
        
        return results
    
    def check_grub_password(self):
        """مورد ۷۱: رمزگذاری GRUB"""
        grub_cfg = self._read_file('/boot/grub/grub.cfg')
        
        if not grub_cfg:
            return self._make_result(
                id='SVC-071',
                category='بوت',
                title='رمزگذاری GRUB',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary='فایل grub.cfg قابل خواندن نیست',
                evidence='Cannot read /boot/grub/grub.cfg',
                recommendation='بررسی دسترسی به grub.cfg',
                technical='Permission denied',
                weight=8
            )
        
        if 'password' in grub_cfg or 'password_pbkdf2' in grub_cfg:
            return self._make_result(
                id='SVC-071',
                category='بوت',
                title='رمزگذاری GRUB',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='GRUB با رمز عبور محافظت شده است',
                evidence='password/password_pbkdf2 found in grub.cfg',
                recommendation='تنظیمات صحیح است',
                technical='GRUB password protected',
                weight=8
            )
        else:
            return self._make_result(
                id='SVC-071',
                category='بوت',
                title='رمزگذاری GRUB',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='GRUB با رمز عبور محافظت نشده است',
                evidence='No password found in grub.cfg',
                recommendation='با grub-mkpasswd-pbkdf2 رمز عبور برای GRUB تنظیم کنید',
                technical='GRUB not password protected',
                weight=8
            )
    
    def check_unnecessary_services(self):
        """مورد ۷۲: غیرفعال‌سازی سرویس‌های غیرضروری"""
        services = ['avahi-daemon', 'cups', 'bluetooth']
        running = []
        
        for service in services:
            status = self._exec(f"systemctl is-active {service} 2>/dev/null")
            if status and 'active' in status:
                running.append(service)
        
        if not running:
            return self._make_result(
                id='SVC-072',
                category='بوت',
                title='غیرفعال‌سازی سرویس‌های غیرضروری',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='سرویس‌های غیرضروری غیرفعال هستند',
                evidence='avahi-daemon, cups, bluetooth are disabled',
                recommendation='تنظیمات صحیح است',
                technical='Unnecessary services disabled',
                weight=7
            )
        else:
            return self._make_result(
                id='SVC-072',
                category='بوت',
                title='غیرفعال‌سازی سرویس‌های غیرضروری',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'سرویس‌های زیر در حال اجرا هستند: {", ".join(running)}',
                evidence=f'Running: {running}',
                recommendation=f'systemctl stop {", ".join(running)} && systemctl disable {", ".join(running)}',
                technical=f'Unnecessary services running: {running}',
                weight=7
            )
    
    def check_service_hardening(self):
        expected = {'PrivateTmp': 'yes', 'NoNewPrivileges': 'yes', 'ProtectSystem': 'strict'}
        output = self._exec('systemctl show ssh.service '+ ' '.join('--property='+k for k in expected))
        values = dict(line.split('=',1) for line in output.splitlines() if '=' in line)
        good = all(values.get(k) == v for k,v in expected.items())
        return self.verdict('SVC-073', CheckStatus.WARNING if good else CheckStatus.FAIL, output,
            'تنظیمات مؤثر ssh.service بررسی شد؛ سایر سرویس‌های حساس نیازمند ممیزی جدا هستند')
    
    def check_ntp(self):
        """مورد ۷۴: تنظیم NTP امن"""
        # بررسی chrony
        chrony_installed = self._exec("dpkg -l chrony 2>/dev/null | grep '^ii'")
        
        if chrony_installed:
            chrony_conf = self._read_file('/etc/chrony/chrony.conf')
            if chrony_conf:
                return self._make_result(
                    id='SVC-074',
                    category='بوت',
                    title='تنظیم NTP امن',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='chrony به عنوان NTP پیکربندی شده است',
                    evidence='chrony installed and configured',
                    recommendation='تنظیمات صحیح است',
                    technical='chrony NTP configured',
                    weight=5
                )
        
        # بررسی ntp
        ntp_installed = self._exec("dpkg -l ntp 2>/dev/null | grep '^ii'")
        
        if ntp_installed:
            return self._make_result(
                id='SVC-074',
                category='بوت',
                title='تنظیم NTP امن',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ntp به عنوان NTP پیکربندی شده است',
                evidence='ntp installed and configured',
                recommendation='تنظیمات صحیح است',
                technical='ntp NTP configured',
                weight=5
            )
        
        # بررسی systemd-timesyncd
        timesyncd = self._exec("systemctl is-active systemd-timesyncd 2>/dev/null")
        if timesyncd and 'active' in timesyncd:
            return self._make_result(
                id='SVC-074',
                category='بوت',
                title='تنظیم NTP امن',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='systemd-timesyncd به عنوان NTP پیکربندی شده است',
                evidence='systemd-timesyncd active',
                recommendation='تنظیمات صحیح است',
                technical='systemd-timesyncd NTP configured',
                weight=5
            )
        
        return self._make_result(
            id='SVC-074',
            category='بوت',
            title='تنظیم NTP امن',
            status=CheckStatus.FAIL,
            severity=Severity.MEDIUM,
            summary='هیچ NTP پیکربندی نشده است',
            evidence='No NTP service found',
            recommendation='chrony را نصب و پیکربندی کنید: apt install chrony',
            technical='NTP not configured',
            weight=5
        )
    
    def check_ctrl_alt_del(self):
        """مورد ۷۵: غیرفعال‌سازی ctrl-alt-del"""
        # بررسی سرویس
        ctrl_alt_del = self._exec("systemctl status ctrl-alt-del.target 2>/dev/null | head -3")
        
        if ctrl_alt_del and 'Loaded: masked' in ctrl_alt_del:
            return self._make_result(
                id='SVC-075',
                category='بوت',
                title='غیرفعال‌سازی ctrl-alt-del',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ctrl-alt-del.target غیرفعال است',
                evidence='ctrl-alt-del.target masked',
                recommendation='تنظیمات صحیح است',
                technical='ctrl-alt-del disabled',
                weight=4
            )
        else:
            return self._make_result(
                id='SVC-075',
                category='بوت',
                title='غیرفعال‌سازی ctrl-alt-del',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='ctrl-alt-del.target فعال است',
                evidence='ctrl-alt-del.target not masked',
                recommendation='systemctl mask ctrl-alt-del.target را اجرا کنید',
                technical='ctrl-alt-del enabled',
                weight=4
            )
    
    def check_grub_timeout(self):
        """مورد ۷۶: تنظیم GRUB_TIMEOUT"""
        grub_default = self._read_file('/etc/default/grub')
        
        if not grub_default:
            return self._make_result(
                id='SVC-076',
                category='بوت',
                title='تنظیم GRUB_TIMEOUT',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل /etc/default/grub قابل خواندن نیست',
                evidence='Cannot read /etc/default/grub',
                recommendation='بررسی دسترسی به /etc/default/grub',
                technical='Permission denied',
                weight=4
            )
        
        import re
        match = re.search(r'GRUB_TIMEOUT=(\d+)', grub_default)
        
        if match:
            timeout = int(match.group(1))
            if 0 <= timeout <= 5:
                return self._make_result(
                    id='SVC-076',
                    category='بوت',
                    title='تنظیم GRUB_TIMEOUT',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary=f'GRUB_TIMEOUT={timeout} (مناسب)',
                    evidence=f'GRUB_TIMEOUT={timeout}',
                    recommendation='تنظیمات صحیح است',
                    technical=f'GRUB_TIMEOUT={timeout}',
                    weight=4
                )
            else:
                return self._make_result(
                    id='SVC-076',
                    category='بوت',
                    title='تنظیم GRUB_TIMEOUT',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary=f'GRUB_TIMEOUT={timeout} (مقدار نامناسب)',
                    evidence=f'GRUB_TIMEOUT={timeout}',
                    recommendation='GRUB_TIMEOUT را روی ۰ تا ۵ تنظیم کنید',
                    technical=f'GRUB_TIMEOUT={timeout}',
                    weight=4
                )
        else:
            return self._make_result(
                id='SVC-076',
                category='بوت',
                title='تنظیم GRUB_TIMEOUT',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='GRUB_TIMEOUT تنظیم نشده است',
                evidence='GRUB_TIMEOUT not found',
                recommendation='GRUB_TIMEOUT=5 را به /etc/default/grub اضافه کنید',
                technical='GRUB_TIMEOUT not configured',
                weight=4
            )
    
    def check_systemd_coredump(self):
        """مورد ۷۷: غیرفعال‌سازی systemd-coredump"""
        # بررسی سرویس
        coredump = self._exec("systemctl status systemd-coredump 2>/dev/null | head -3")
        
        if coredump and 'Loaded: masked' in coredump:
            return self._make_result(
                id='SVC-077',
                category='بوت',
                title='غیرفعال‌سازی systemd-coredump',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='systemd-coredump غیرفعال است',
                evidence='systemd-coredump masked',
                recommendation='تنظیمات صحیح است',
                technical='systemd-coredump disabled',
                weight=4
            )
        else:
            return self._make_result(
                id='SVC-077',
                category='بوت',
                title='غیرفعال‌سازی systemd-coredump',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='systemd-coredump فعال است (اختیاری)',
                evidence='systemd-coredump enabled',
                recommendation='اگر نیاز نیست، systemd-coredump را غیرفعال کنید',
                technical='systemd-coredump enabled',
                weight=4
            )
    
    def check_systemd_security(self):
        """مورد ۷۸: systemd-analyze security"""
        output = self._exec("systemd-analyze security 2>/dev/null | head -5")
        
        if output:
            # بررسی امتیاز کلی
            import re
            match = re.search(r'Overall security score: (\d+\.?\d*)', output)
            if match:
                score = float(match.group(1))
                if score <= 8.0:
                    return self._make_result(
                        id='SVC-078',
                        category='بوت',
                        title='systemd-analyze security',
                        status=CheckStatus.PASS,
                        severity=Severity.INFO,
                        summary=f'امتیاز امنیت systemd: {score} (خوب)',
                        evidence=f'Overall score: {score}',
                        recommendation='تنظیمات صحیح است',
                        technical=f'systemd security score: {score}',
                        weight=6
                    )
                else:
                    return self._make_result(
                        id='SVC-078',
                        category='بوت',
                        title='systemd-analyze security',
                        status=CheckStatus.WARNING,
                        severity=Severity.MEDIUM,
                        summary=f'امتیاز امنیت systemd: {score} (نیاز به بهبود)',
                        evidence=f'Overall score: {score}',
                        recommendation='سرویس‌های با امتیاز پایین را بررسی و اصلاح کنید',
                        technical=f'systemd security score: {score}',
                        weight=6
                    )
        
        return self._make_result(
            id='SVC-078',
            category='بوت',
            title='systemd-analyze security',
            status=CheckStatus.WARNING,
            severity=Severity.MEDIUM,
            summary='نمی‌توان امتیاز systemd را محاسبه کرد',
            evidence='systemd-analyze security failed',
            recommendation='بررسی دستی سرویس‌ها با systemd-analyze security',
            technical='Cannot compute systemd security score',
            weight=6
        )
    
    def check_systemd_protect(self):
        expected = {'ProtectHome': 'yes', 'ProtectKernelTunables': 'yes'}
        output = self._exec('systemctl show ssh.service '+ ' '.join('--property='+k for k in expected))
        values = dict(line.split('=',1) for line in output.splitlines() if '=' in line)
        good = all(values.get(k) == v for k,v in expected.items())
        return self.verdict('SVC-079', CheckStatus.WARNING if good else CheckStatus.FAIL, output,
            'تنظیمات مؤثر ssh.service بررسی شد؛ سایر سرویس‌های حساس نیازمند ممیزی جدا هستند')
