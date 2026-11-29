# checks/section3_ssh.py
from .base_check import BaseCheck, CheckStatus, Severity
import re

class SSHCheck(BaseCheck):
    """بررسی‌های بخش ۳: سخت‌سازی SSH"""
    
    def run(self) -> list:
        results = []
        
        # چک ۱۹: تنظیمات پایه SSH
        results.append(self.check_ssh_basic())
        
        # چک ۲۰: MaxAuthTries و LoginGraceTime
        results.append(self.check_ssh_auth_limits())
        
        # چک ۲۱: ClientAliveInterval
        results.append(self.check_ssh_client_alive())
        
        # چک ۲۲: KbdInteractiveAuthentication
        results.append(self.check_ssh_kbd_interactive())
        
        # چک ۲۳: AllowUsers و تغییر پورت
        results.append(self.check_ssh_allow_users())
        
        # چک ۲۴: Match Address
        results.append(self.check_ssh_match_address())
        
        # چک ۲۵: TCPKeepAlive و UsePAM
        results.append(self.check_ssh_tcp_pam())
        
        # چک ۲۶: الگوریتم‌های قوی
        results.append(self.check_ssh_algorithms())
        
        # چک ۲۷: AgentForwarding و TcpForwarding
        results.append(self.check_ssh_forwarding())
        
        # چک ۲۸: Banner
        results.append(self.check_ssh_banner())
        
        return results
    
    def get_ssh_config(self):
        values = self.effective_ssh()
        names = ('PermitRootLogin PasswordAuthentication Protocol MaxAuthTries LoginGraceTime X11Forwarding '
                 'ClientAliveInterval ClientAliveCountMax KbdInteractiveAuthentication AllowUsers AllowGroups '
                 'Port TCPKeepAlive UsePAM Ciphers MACs KexAlgorithms AllowAgentForwarding AllowTcpForwarding Banner').split()
        canonical = {name.lower():name for name in names}
        return '\n'.join(canonical.get(k, k)+' '+v for k,v in values.items())
    
    def check_ssh_basic(self):
        """مورد ۱۹: تنظیمات پایه SSH"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-019',
                category='SSH',
                title='تنظیمات پایه SSH',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=15
            )
        
        checks = {
            'PermitRootLogin': 'no',
            'PasswordAuthentication': 'no'
        }
        
        failed = []
        for key, expected in checks.items():
            if not self._check_config_value(config, key, expected):
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='SSH-019',
                category='SSH',
                title='تنظیمات پایه SSH',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تنظیمات پایه SSH به درستی پیکربندی شده است',
                evidence='Effective PermitRootLogin no, PasswordAuthentication no; modern OpenSSH uses protocol 2',
                recommendation='تنظیمات صحیح است',
                technical='SSH basic config OK',
                weight=15
            )
        else:
            return self._make_result(
                id='SSH-019',
                category='SSH',
                title='تنظیمات پایه SSH',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation=f'{", ".join(failed)} را در sshd_config اصلاح کنید',
                technical=f'SSH basic config issues: {failed}',
                weight=15
            )
    
    def check_ssh_auth_limits(self):
        """مورد ۲۰: MaxAuthTries و LoginGraceTime"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-020',
                category='SSH',
                title='محدودیت‌های احراز هویت SSH',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=10
            )
        
        checks = {
            'MaxAuthTries': '3',
            'LoginGraceTime': '60',
            'X11Forwarding': 'no'
        }
        
        failed = []
        for key, expected in checks.items():
            if not self._check_config_value(config, key, expected):
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='SSH-020',
                category='SSH',
                title='محدودیت‌های احراز هویت SSH',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='محدودیت‌های احراز هویت به درستی تنظیم شده است',
                evidence='MaxAuthTries=3, LoginGraceTime=60, X11Forwarding=no',
                recommendation='تنظیمات صحیح است',
                technical='SSH auth limits OK',
                weight=10
            )
        else:
            return self._make_result(
                id='SSH-020',
                category='SSH',
                title='محدودیت‌های احراز هویت SSH',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation=f'{", ".join(failed)} را در sshd_config اصلاح کنید',
                technical=f'SSH auth limits issues: {failed}',
                weight=10
            )
    
    def check_ssh_client_alive(self):
        c = self.effective_ssh()
        good = c.get('clientaliveinterval') == '300' and c.get('clientalivecountmax') == '0'
        return self.verdict('SSH-021', CheckStatus.PASS if good else CheckStatus.FAIL,
            f"ClientAliveInterval={c.get('clientaliveinterval')}; ClientAliveCountMax={c.get('clientalivecountmax')}")
    
    def check_ssh_kbd_interactive(self):
        """مورد ۲۲: KbdInteractiveAuthentication"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-022',
                category='SSH',
                title='KbdInteractiveAuthentication',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=6
            )
        
        if self._check_config_value(config, 'KbdInteractiveAuthentication', 'no'):
            return self._make_result(
                id='SSH-022',
                category='SSH',
                title='KbdInteractiveAuthentication',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='KbdInteractiveAuthentication غیرفعال است',
                evidence='KbdInteractiveAuthentication no',
                recommendation='تنظیمات صحیح است',
                technical='KbdInteractiveAuthentication disabled',
                weight=6
            )
        else:
            return self._make_result(
                id='SSH-022',
                category='SSH',
                title='KbdInteractiveAuthentication',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='KbdInteractiveAuthentication فعال است (برای OpenSSH >= 8.7)',
                evidence='KbdInteractiveAuthentication not set to no',
                recommendation='KbdInteractiveAuthentication=no را به sshd_config اضافه کنید',
                technical='KbdInteractiveAuthentication not disabled',
                weight=6
            )
    
    def check_ssh_allow_users(self):
        """مورد ۲۳: AllowUsers/AllowGroups و تغییر پورت"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-023',
                category='SSH',
                title='AllowUsers/AllowGroups و تغییر پورت',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=8
            )
        
        # بررسی AllowUsers یا AllowGroups
        has_allow = False
        if 'AllowUsers' in config or 'AllowGroups' in config:
            has_allow = True
        
        # بررسی پورت
        port_match = re.search(r'Port\s+(\d+)', config)
        port_changed = port_match and int(port_match.group(1)) != 22
        
        if has_allow and port_changed:
            return self._make_result(
                id='SSH-023',
                category='SSH',
                title='AllowUsers/AllowGroups و تغییر پورت',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='AllowUsers/AllowGroups فعال است و پورت تغییر کرده است',
                evidence=f'AllowUsers/AllowGroups enabled, Port={port_match.group(1)}',
                recommendation='تنظیمات صحیح است',
                technical='SSH access restricted and port changed',
                weight=8
            )
        elif has_allow:
            return self._make_result(
                id='SSH-023',
                category='SSH',
                title='AllowUsers/AllowGroups و تغییر پورت',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='AllowUsers/AllowGroups فعال است اما پورت پیش‌فرض است',
                evidence='AllowUsers/AllowGroups enabled, Port=22',
                recommendation='پورت SSH را از 22 به یک پورت غیراستاندارد تغییر دهید',
                technical='AllowUsers/AllowGroups enabled but default port used',
                weight=8
            )
        elif port_changed:
            return self._make_result(
                id='SSH-023',
                category='SSH',
                title='AllowUsers/AllowGroups و تغییر پورت',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='پورت تغییر کرده اما AllowUsers/AllowGroups فعال نیست',
                evidence=f'Port changed to {port_match.group(1)}, no AllowUsers/AllowGroups',
                recommendation='AllowUsers یا AllowGroups را برای محدودسازی دسترسی فعال کنید',
                technical='Port changed but no user/group restriction',
                weight=8
            )
        else:
            return self._make_result(
                id='SSH-023',
                category='SSH',
                title='AllowUsers/AllowGroups و تغییر پورت',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='هیچ محدودیتی برای دسترسی SSH اعمال نشده است',
                evidence='No AllowUsers/AllowGroups, default port 22',
                recommendation='AllowUsers یا AllowGroups را فعال کنید و پورت SSH را تغییر دهید',
                technical='No SSH access restrictions',
                weight=8
            )
    
    def check_ssh_match_address(self):
        config = self._read_file('/etc/ssh/sshd_config', need_sudo=True) or ''
        snippets = self._exec("find /etc/ssh/sshd_config.d -maxdepth 1 -name '*.conf' -exec cat {} \;")
        matches = [line.strip() for line in (config+'\n'+snippets).splitlines() if line.lstrip().lower().startswith('match ') and 'address' in line.lower()]
        return self.verdict('SSH-024', CheckStatus.WARNING, '\n'.join(matches) or 'No Match Address found',
            'محدوده آدرس‌ها و سیاست دسترسی باید توسط مدیر تأیید شود',
            'وجود Match Address به تنهایی دسترسی سایر آدرس‌ها را مسدود نمی‌کند؛ تنظیمات مؤثر و فایروال را بررسی کنید')
    
    def check_ssh_tcp_pam(self):
        """مورد ۲۵: TCPKeepAlive و UsePAM"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-025',
                category='SSH',
                title='TCPKeepAlive و UsePAM',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=5
            )
        
        tcp_ok = self._check_config_value(config, 'TCPKeepAlive', 'no')
        pam_ok = self._check_config_value(config, 'UsePAM', 'yes')
        
        if tcp_ok and pam_ok:
            return self._make_result(
                id='SSH-025',
                category='SSH',
                title='TCPKeepAlive و UsePAM',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='TCPKeepAlive غیرفعال و UsePAM فعال است',
                evidence='TCPKeepAlive no, UsePAM yes',
                recommendation='تنظیمات صحیح است',
                technical='TCPKeepAlive disabled, UsePAM enabled',
                weight=5
            )
        else:
            issues = []
            if not tcp_ok:
                issues.append('TCPKeepAlive should be no')
            if not pam_ok:
                issues.append('UsePAM should be yes')
            
            return self._make_result(
                id='SSH-025',
                category='SSH',
                title='TCPKeepAlive و UsePAM',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(issues)}',
                evidence=f'Issues: {issues}',
                recommendation='TCPKeepAlive=no و UsePAM=yes را در sshd_config تنظیم کنید',
                technical=f'SSH TCP/PAM issues: {issues}',
                weight=5
            )
    
    def check_ssh_algorithms(self):
        """مورد ۲۶: الگوریتم‌های قوی"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-026',
                category='SSH',
                title='الگوریتم‌های قوی SSH',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=10
            )
        
        # بررسی الگوریتم‌ها
        has_ciphers = re.search(r'Ciphers\s+(.+)', config)
        has_macs = re.search(r'MACs\s+(.+)', config)
        has_kex = re.search(r'KexAlgorithms\s+(.+)', config)
        
        if has_ciphers and has_macs and has_kex:
            ciphers = has_ciphers.group(1)
            macs = has_macs.group(1)
            kex = has_kex.group(1)
            
            # بررسی وجود الگوریتم‌های ضعیف
            weak_ciphers = ['arcfour', '3des', 'blowfish']
            weak_macs = ['md5', 'sha1']
            
            has_weak = False
            for weak in weak_ciphers:
                if weak in ciphers.lower():
                    has_weak = True
                    break
            
            for weak in weak_macs:
                if weak in macs.lower():
                    has_weak = True
                    break
            
            if not has_weak:
                return self._make_result(
                    id='SSH-026',
                    category='SSH',
                    title='الگوریتم‌های قوی SSH',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='الگوریتم‌های قوی در SSH پیکربندی شده است',
                    evidence=f'Ciphers, MACs, KexAlgorithms configured',
                    recommendation='تنظیمات صحیح است',
                    technical='Strong algorithms configured',
                    weight=10
                )
            else:
                return self._make_result(
                    id='SSH-026',
                    category='SSH',
                    title='الگوریتم‌های قوی SSH',
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    summary='الگوریتم‌های ضعیف در SSH پیکربندی شده است',
                    evidence=f'Weak algorithms found: {ciphers} {macs}',
                    recommendation='Ciphers, MACs, KexAlgorithms را با الگوریتم‌های قوی جایگزین کنید',
                    technical='Weak algorithms configured',
                    weight=10
                )
        else:
            return self._make_result(
                id='SSH-026',
                category='SSH',
                title='الگوریتم‌های قوی SSH',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='الگوریتم‌های SSH به صراحت پیکربندی نشده است',
                evidence='Ciphers, MACs, or KexAlgorithms not configured',
                recommendation='Ciphers, MACs, KexAlgorithms را با الگوریتم‌های قوی پیکربندی کنید',
                technical='Algorithms not explicitly configured',
                weight=10
            )
    
    def check_ssh_forwarding(self):
        """مورد ۲۷: AgentForwarding و TcpForwarding"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-027',
                category='SSH',
                title='AgentForwarding و TcpForwarding',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=5
            )
        
        agent_ok = self._check_config_value(config, 'AllowAgentForwarding', 'no')
        tcp_ok = self._check_config_value(config, 'AllowTcpForwarding', 'no')
        
        if agent_ok and tcp_ok:
            return self._make_result(
                id='SSH-027',
                category='SSH',
                title='AgentForwarding و TcpForwarding',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='AgentForwarding و TcpForwarding غیرفعال است',
                evidence='AllowAgentForwarding no, AllowTcpForwarding no',
                recommendation='تنظیمات صحیح است',
                technical='Forwarding disabled',
                weight=5
            )
        else:
            issues = []
            if not agent_ok:
                issues.append('AllowAgentForwarding should be no')
            if not tcp_ok:
                issues.append('AllowTcpForwarding should be no')
            
            return self._make_result(
                id='SSH-027',
                category='SSH',
                title='AgentForwarding و TcpForwarding',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر نیاز به بررسی دارند: {", ".join(issues)}',
                evidence=f'Issues: {issues}',
                recommendation='اگر نیازی نیست، AllowAgentForwarding=no و AllowTcpForwarding=no را تنظیم کنید',
                technical=f'Forwarding issues: {issues}',
                weight=5
            )
    
    def check_ssh_banner(self):
        """مورد ۲۸: Banner"""
        config = self.get_ssh_config()
        
        if not config:
            return self._make_result(
                id='SSH-028',
                category='SSH',
                title='Banner SSH',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل sshd_config قابل خواندن نیست',
                evidence='Cannot read sshd_config',
                recommendation='بررسی دسترسی به /etc/ssh/sshd_config',
                technical='Permission denied',
                weight=4
            )
        
        # بررسی Banner
        banner_match = re.search(r'Banner\s+(/etc/issue\.net)', config)
        if banner_match:
            banner_file = banner_match.group(1)
            # بررسی وجود فایل
            if self._file_exists(banner_file):
                return self._make_result(
                    id='SSH-028',
                    category='SSH',
                    title='Banner SSH',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='Banner SSH پیکربندی شده است',
                    evidence=f'Banner {banner_file} exists',
                    recommendation='تنظیمات صحیح است',
                    technical='SSH banner configured',
                    weight=4
                )
            else:
                return self._make_result(
                    id='SSH-028',
                    category='SSH',
                    title='Banner SSH',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='Banner پیکربندی شده اما فایل وجود ندارد',
                    evidence=f'Banner {banner_file} not found',
                    recommendation=f'فایل {banner_file} را با پیام حقوقی مناسب ایجاد کنید',
                    technical='Banner file missing',
                    weight=4
                )
        else:
            return self._make_result(
                id='SSH-028',
                category='SSH',
                title='Banner SSH',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='Banner SSH پیکربندی نشده است (اختیاری)',
                evidence='Banner not configured',
                recommendation='Banner /etc/issue.net را به sshd_config اضافه کنید',
                technical='SSH banner not configured',
                weight=4
            )