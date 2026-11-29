# checks/section4_network.py
from .base_check import BaseCheck, CheckStatus, Severity
import re

class NetworkCheck(BaseCheck):
    """بررسی‌های بخش ۴: فایروال و امنیت شبکه"""
    
    def run(self) -> list:
        results = []
        
        # چک ۲۹: فعال‌سازی ufw
        results.append(self.check_ufw())
        
        # چک ۳۰: غیرفعال‌سازی IPv6
        results.append(self.check_ipv6())
        
        # چک ۳۱: غیرفعال‌سازی سرویس‌های listening غیرضروری
        results.append(self.check_unnecessary_services())
        
        # چک ۳۲: تنظیم sysctl شبکه
        results.append(self.check_network_sysctl())
        
        # چک ۳۳: غیرفعال‌سازی ICMP redirects
        results.append(self.check_icmp_redirects())
        
        # چک ۳۴: محدودسازی SSH با Match Address
        results.append(self.check_ssh_match_address())
        
        # چک ۳۵: غیرفعال‌سازی accept_source_route
        results.append(self.check_source_route())
        
        # چک ۳۶: تنظیم icmp_echo_ignore_broadcasts
        results.append(self.check_icmp_broadcasts())
        
        # چک ۳۷: فعال‌سازی log_martians
        results.append(self.check_log_martians())
        
        # چک ۳۸: غیرفعال‌سازی IPv6 (تکمیلی)
        results.append(self.check_ipv6_disable())
        
        return results
    
    def check_ufw(self):
        """مورد ۲۹: فعال‌سازی ufw"""
        output = self._exec("ufw status verbose 2>/dev/null")
        
        if not output:
            return self._make_result(
                id='NET-029',
                category='فایروال',
                title='فعال‌سازی ufw',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='ufw نصب نیست یا فعال نیست',
                evidence='ufw not found or not active',
                recommendation='پکیج ufw را نصب و فعال کنید: apt install ufw && ufw enable',
                technical='ufw not installed or inactive',
                weight=15
            )
        
        if 'Status: active' in output:
            # بررسی default policies
            if 'Default: deny (incoming)' in output and 'deny (outgoing)' in output:
                return self._make_result(
                    id='NET-029',
                    category='فایروال',
                    title='فعال‌سازی ufw',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='ufw فعال است با سیاست deny incoming/outgoing',
                    evidence='ufw active with deny policies',
                    recommendation='تنظیمات صحیح است',
                    technical='ufw enabled with deny policies',
                    weight=15
                )
            else:
                return self._make_result(
                    id='NET-029',
                    category='فایروال',
                    title='فعال‌سازی ufw',
                    status=CheckStatus.WARNING,
                    severity=Severity.HIGH,
                    summary='ufw فعال است اما سیاست‌های پیش‌فرض صحیح نیست',
                    evidence='ufw active but default policies not deny',
                    recommendation='ufw default deny incoming و deny outgoing را تنظیم کنید',
                    technical='ufw default policies misconfigured',
                    weight=15
                )
        else:
            return self._make_result(
                id='NET-029',
                category='فایروال',
                title='فعال‌سازی ufw',
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                summary='ufw غیرفعال است',
                evidence='ufw status: inactive',
                recommendation='ufw را فعال کنید: ufw enable',
                technical='ufw inactive',
                weight=15
            )
    
    def check_ipv6(self):
        """مورد ۳۰: غیرفعال‌سازی IPv6"""
        # بررسی sysctl
        sysctl_output = self._exec("sysctl net.ipv6.conf.all.disable_ipv6 2>/dev/null")
        
        if sysctl_output and 'net.ipv6.conf.all.disable_ipv6 = 1' in sysctl_output:
            return self._make_result(
                id='NET-030',
                category='شبکه',
                title='غیرفعال‌سازی IPv6',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='IPv6 از طریق sysctl غیرفعال شده است',
                evidence='net.ipv6.conf.all.disable_ipv6=1',
                recommendation='تنظیمات صحیح است',
                technical='IPv6 disabled via sysctl',
                weight=6
            )
        else:
            # بررسی GRUB
            grub = self._read_file('/etc/default/grub')
            if grub and 'ipv6.disable=1' in grub:
                return self._make_result(
                    id='NET-030',
                    category='شبکه',
                    title='غیرفعال‌سازی IPv6',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='IPv6 از طریق GRUB غیرفعال شده است',
                    evidence='ipv6.disable=1 in GRUB',
                    recommendation='تنظیمات صحیح است',
                    technical='IPv6 disabled via GRUB',
                    weight=6
                )
            else:
                return self._make_result(
                    id='NET-030',
                    category='شبکه',
                    title='غیرفعال‌سازی IPv6',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='IPv6 فعال است (اگر نیاز نیست، غیرفعال کنید)',
                    evidence='IPv6 not disabled',
                    recommendation='در صورت عدم نیاز به IPv6، آن را غیرفعال کنید',
                    technical='IPv6 enabled',
                    weight=6
                )
    
    def check_unnecessary_services(self):
        """مورد ۳۱: غیرفعال‌سازی سرویس‌های listening غیرضروری"""
        output = self._exec("ss -tlnp 2>/dev/null | grep -v '127.0.0.1' | grep LISTEN")
        
        if not output:
            return self._make_result(
                id='NET-031',
                category='شبکه',
                title='غیرفعال‌سازی سرویس‌های listening غیرضروری',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ سرویس external listening یافت نشد',
                evidence='No external listening services',
                recommendation='تنظیمات صحیح است',
                technical='No unnecessary listening services',
                weight=8
            )
        
        # شناسایی سرویس‌های پرخطر
        dangerous_ports = {
            '21': 'FTP (ناامن)',
            '23': 'Telnet (بسیار ناامن)',
            '25': 'SMTP (بدون TLS)',
            '80': 'HTTP (بدون TLS)',
            '110': 'POP3 (ناامن)',
            '143': 'IMAP (ناامن)',
            '445': 'SMB (ممکن است ناامن باشد)',
            '3306': 'MySQL (بدون TLS)',
            '5432': 'PostgreSQL (بدون TLS)'
        }
        
        found_risky = []
        lines = output.split('\n')
        for line in lines:
            if not line.strip():
                continue
            parts = line.split()
            for port, desc in dangerous_ports.items():
                if f':{port}' in line:
                    found_risky.append(f"پورت {port} ({desc})")
                    break
        
        if found_risky:
            return self._make_result(
                id='NET-031',
                category='شبکه',
                title='غیرفعال‌سازی سرویس‌های listening غیرضروری',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary=f'سرویس‌های پرخطر یافت شد: {", ".join(found_risky)}',
                evidence=f'Risky services: {found_risky}',
                recommendation='سرویس‌های غیرضروری را متوقف و غیرفعال کنید',
                technical=f'Risky services listening: {found_risky}',
                weight=8
            )
        else:
            return self._make_result(
                id='NET-031',
                category='شبکه',
                title='غیرفعال‌سازی سرویس‌های listening غیرضروری',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='سرویس‌های پرخطر یافت نشد',
                evidence='No high-risk services found',
                recommendation='تنظیمات صحیح است',
                technical='No unnecessary services found',
                weight=8
            )
    
    def check_network_sysctl(self):
        """مورد ۳۲: تنظیم sysctl شبکه"""
        sysctl_keys = {
            'net.ipv4.ip_forward': '0',
            'net.ipv4.tcp_syncookies': '1',
            'net.ipv4.conf.all.rp_filter': '1'
        }
        
        failed = []
        for key, expected in sysctl_keys.items():
            output = self._exec(f"sysctl {key} 2>/dev/null")
            if output and expected in output:
                pass
            else:
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='NET-032',
                category='شبکه',
                title='تنظیم sysctl شبکه',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تنظیمات sysctl شبکه صحیح است',
                evidence='ip_forward=0, tcp_syncookies=1, rp_filter=1',
                recommendation='تنظیمات صحیح است',
                technical='Network sysctl configured correctly',
                weight=8
            )
        else:
            return self._make_result(
                id='NET-032',
                category='شبکه',
                title='تنظیم sysctl شبکه',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'تنظیمات sysctl زیر مشکل دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation=f'{", ".join(failed)} را در /etc/sysctl.conf اصلاح کنید',
                technical=f'Network sysctl issues: {failed}',
                weight=8
            )
    
    def check_icmp_redirects(self):
        """مورد ۳۳: غیرفعال‌سازی ICMP redirects"""
        sysctl_keys = {
            'net.ipv4.conf.all.accept_redirects': '0',
            'net.ipv4.conf.all.send_redirects': '0'
        }
        
        failed = []
        for key, expected in sysctl_keys.items():
            output = self._exec(f"sysctl {key} 2>/dev/null")
            if output and expected in output:
                pass
            else:
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='NET-033',
                category='شبکه',
                title='غیرفعال‌سازی ICMP redirects',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ICMP redirects غیرفعال است',
                evidence='accept_redirects=0, send_redirects=0',
                recommendation='تنظیمات صحیح است',
                technical='ICMP redirects disabled',
                weight=6
            )
        else:
            return self._make_result(
                id='NET-033',
                category='شبکه',
                title='غیرفعال‌سازی ICMP redirects',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation='ICMP redirects را در /etc/sysctl.conf غیرفعال کنید',
                technical=f'ICMP redirects issues: {failed}',
                weight=6
            )
    
    def check_ssh_match_address(self):
        from .section3_ssh import SSHCheck
        result = SSHCheck(self.ssh).check_ssh_match_address()
        return self.verdict('NET-034', result.status, result.evidence, result.summary, result.recommendation)
    
    def check_source_route(self):
        """مورد ۳۵: غیرفعال‌سازی accept_source_route"""
        output = self._exec("sysctl net.ipv4.conf.all.accept_source_route 2>/dev/null")
        
        if output and 'net.ipv4.conf.all.accept_source_route = 0' in output:
            return self._make_result(
                id='NET-035',
                category='شبکه',
                title='غیرفعال‌سازی accept_source_route',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='accept_source_route غیرفعال است',
                evidence='net.ipv4.conf.all.accept_source_route=0',
                recommendation='تنظیمات صحیح است',
                technical='accept_source_route disabled',
                weight=5
            )
        else:
            return self._make_result(
                id='NET-035',
                category='شبکه',
                title='غیرفعال‌سازی accept_source_route',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='accept_source_route فعال است',
                evidence='accept_source_route not disabled',
                recommendation='net.ipv4.conf.all.accept_source_route=0 را به /etc/sysctl.conf اضافه کنید',
                technical='accept_source_route enabled',
                weight=5
            )
    
    def check_icmp_broadcasts(self):
        """مورد ۳۶: تنظیم icmp_echo_ignore_broadcasts"""
        output = self._exec("sysctl net.ipv4.icmp_echo_ignore_broadcasts 2>/dev/null")
        
        if output and 'net.ipv4.icmp_echo_ignore_broadcasts = 1' in output:
            return self._make_result(
                id='NET-036',
                category='شبکه',
                title='تنظیم icmp_echo_ignore_broadcasts',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ICMP broadcasts ignore فعال است',
                evidence='icmp_echo_ignore_broadcasts=1',
                recommendation='تنظیمات صحیح است',
                technical='ICMP broadcasts ignored',
                weight=4
            )
        else:
            return self._make_result(
                id='NET-036',
                category='شبکه',
                title='تنظیم icmp_echo_ignore_broadcasts',
                status=CheckStatus.FAIL,
                severity=Severity.LOW,
                summary='ICMP broadcasts ignore غیرفعال است',
                evidence='icmp_echo_ignore_broadcasts not set to 1',
                recommendation='net.ipv4.icmp_echo_ignore_broadcasts=1 را به /etc/sysctl.conf اضافه کنید',
                technical='ICMP broadcasts not ignored',
                weight=4
            )
    
    def check_log_martians(self):
        """مورد ۳۷: فعال‌سازی log_martians"""
        output = self._exec("sysctl net.ipv4.conf.all.log_martians 2>/dev/null")
        
        if output and 'net.ipv4.conf.all.log_martians = 1' in output:
            return self._make_result(
                id='NET-037',
                category='شبکه',
                title='فعال‌سازی log_martians',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='log_martians فعال است',
                evidence='log_martians=1',
                recommendation='تنظیمات صحیح است',
                technical='log_martians enabled',
                weight=4
            )
        else:
            return self._make_result(
                id='NET-037',
                category='شبکه',
                title='فعال‌سازی log_martians',
                status=CheckStatus.WARNING,
                severity=Severity.LOW,
                summary='log_martians غیرفعال است (اختیاری)',
                evidence='log_martians not set to 1',
                recommendation='net.ipv4.conf.all.log_martians=1 را به /etc/sysctl.conf اضافه کنید',
                technical='log_martians disabled',
                weight=4
            )
    
    def check_ipv6_disable(self):
        """مورد ۳۸: غیرفعال‌سازی IPv6 (تکمیلی)"""
        # بررسی GRUB
        grub = self._read_file('/etc/default/grub')
        
        if grub and 'ipv6.disable=1' in grub:
            return self._make_result(
                id='NET-038',
                category='شبکه',
                title='غیرفعال‌سازی IPv6 (تکمیلی)',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='IPv6 از طریق GRUB غیرفعال شده است',
                evidence='ipv6.disable=1 in GRUB',
                recommendation='تنظیمات صحیح است',
                technical='IPv6 disabled via GRUB',
                weight=4
            )
        else:
            # بررسی sysctl
            sysctl_output = self._exec("sysctl net.ipv6.conf.all.disable_ipv6 2>/dev/null")
            if sysctl_output and 'net.ipv6.conf.all.disable_ipv6 = 1' in sysctl_output:
                return self._make_result(
                    id='NET-038',
                    category='شبکه',
                    title='غیرفعال‌سازی IPv6 (تکمیلی)',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='IPv6 از طریق sysctl غیرفعال شده است',
                    evidence='net.ipv6.conf.all.disable_ipv6=1',
                    recommendation='تنظیمات صحیح است',
                    technical='IPv6 disabled via sysctl',
                    weight=4
                )
            else:
                return self._make_result(
                    id='NET-038',
                    category='شبکه',
                    title='غیرفعال‌سازی IPv6 (تکمیلی)',
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    summary='IPv6 فعال است (اگر نیاز نیست، غیرفعال کنید)',
                    evidence='IPv6 not disabled',
                    recommendation='در صورت عدم نیاز به IPv6، آن را غیرفعال کنید',
                    technical='IPv6 enabled',
                    weight=4
                )