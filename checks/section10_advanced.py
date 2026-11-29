# checks/section10_advanced.py
from .base_check import BaseCheck, CheckStatus, Severity

class AdvancedCheck(BaseCheck):
    """بررسی‌های بخش ۱۰: امنیت شبکه پیشرفته"""
    
    def run(self) -> list:
        results = []
        
        # چک ۸۰: نصب CrowdSec یا fail2ban
        results.append(self.check_fail2ban())
        
        # چک ۸۱: محدودسازی نرخ اتصال SSH
        results.append(self.check_ssh_rate_limit())
        
        # چک ۸۲: پیکربندی tcp_wrappers
        results.append(self.check_tcp_wrappers())
        
        # چک ۸۳: غیرفعال‌سازی سرویس‌های RPC
        results.append(self.check_rpc_services())
        
        # چک ۸۴: محدودسازی دسترسی به cron و at
        results.append(self.check_cron_at_restriction())
        
        return results
    
    def check_fail2ban(self):
        """مورد ۸۰: نصب CrowdSec یا fail2ban"""
        # بررسی fail2ban
        fail2ban = self._exec("dpkg -l fail2ban 2>/dev/null | grep '^ii'")
        crowdsec = self._exec("dpkg -l crowdsec 2>/dev/null | grep '^ii'")
        
        if fail2ban or crowdsec:
            # بررسی فعال بودن
            if fail2ban:
                service = self._exec("systemctl is-active fail2ban 2>/dev/null")
                if service and 'active' in service:
                    return self._make_result(
                        id='ADV-080',
                        category='شبکه پیشرفته',
                        title='نصب CrowdSec یا fail2ban',
                        status=CheckStatus.PASS,
                        severity=Severity.INFO,
                        summary='fail2ban نصب و فعال است',
                        evidence='fail2ban installed and active',
                        recommendation='تنظیمات صحیح است',
                        technical='fail2ban configured',
                        weight=8
                    )
            
            if crowdsec:
                service = self._exec("systemctl is-active crowdsec 2>/dev/null")
                if service and 'active' in service:
                    return self._make_result(
                        id='ADV-080',
                        category='شبکه پیشرفته',
                        title='نصب CrowdSec یا fail2ban',
                        status=CheckStatus.PASS,
                        severity=Severity.INFO,
                        summary='CrowdSec نصب و فعال است',
                        evidence='CrowdSec installed and active',
                        recommendation='تنظیمات صحیح است',
                        technical='CrowdSec configured',
                        weight=8
                    )
            
            # نصب است اما فعال نیست
            return self._make_result(
                id='ADV-080',
                category='شبکه پیشرفته',
                title='نصب CrowdSec یا fail2ban',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary='fail2ban/CrowdSec نصب است اما فعال نیست',
                evidence='Installed but not active',
                recommendation='سرویس را فعال کنید: systemctl enable fail2ban && systemctl start fail2ban',
                technical='fail2ban/CrowdSec installed but inactive',
                weight=8
            )
        else:
            return self._make_result(
                id='ADV-080',
                category='شبکه پیشرفته',
                title='نصب CrowdSec یا fail2ban',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='هیچ سیستم پیشگیری از نفوذ نصب نیست',
                evidence='No IPS/IDS installed',
                recommendation='fail2ban یا CrowdSec را نصب کنید',
                technical='No IPS/IDS configured',
                weight=8
            )
    
    def check_ssh_rate_limit(self):
        """مورد ۸۱: محدودسازی نرخ اتصال SSH"""
        # بررسی ufw limit
        ufw_status = self._exec("ufw status 2>/dev/null | grep '22.*LIMIT'")
        
        if ufw_status:
            return self._make_result(
                id='ADV-081',
                category='شبکه پیشرفته',
                title='محدودسازی نرخ اتصال SSH',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='محدودسازی نرخ اتصال SSH با ufw فعال است',
                evidence='ufw limit ssh configured',
                recommendation='تنظیمات صحیح است',
                technical='SSH rate limiting enabled',
                weight=6
            )
        else:
            return self._make_result(
                id='ADV-081',
                category='شبکه پیشرفته',
                title='محدودسازی نرخ اتصال SSH',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='محدودسازی نرخ اتصال SSH فعال نیست (اختیاری)',
                evidence='ufw limit not configured',
                recommendation='ufw limit ssh را برای محدودسازی نرخ اتصال اضافه کنید',
                technical='SSH rate limiting not configured',
                weight=6
            )
    
    def check_tcp_wrappers(self):
        allow = self._read_file('/etc/hosts.allow') or ''
        deny = self._read_file('/etc/hosts.deny') or ''
        return self.verdict('ADV-082', CheckStatus.WARNING,
            'hosts.allow: '+allow+'\nhosts.deny: '+deny,
            'اثر tcp_wrappers به پشتیبانی سرویس از libwrap وابسته است',
            'وجود hosts.allow/deny برای سرویس‌های فاقد libwrap کافی نیست؛ کنترل دسترسی را با فایروال و تنظیمات سرویس اعمال کنید')
    
    def check_rpc_services(self):
        """مورد ۸۳: غیرفعال‌سازی سرویس‌های RPC"""
        # بررسی rpcbind
        rpcbind = self._exec("dpkg -l rpcbind 2>/dev/null | grep '^ii'")
        
        if rpcbind:
            service = self._exec("systemctl is-active rpcbind 2>/dev/null")
            if service and 'active' in service:
                return self._make_result(
                    id='ADV-083',
                    category='شبکه پیشرفته',
                    title='غیرفعال‌سازی سرویس‌های RPC',
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    summary='rpcbind در حال اجرا است',
                    evidence='rpcbind active',
                    recommendation='در صورت عدم نیاز، rpcbind را متوقف و غیرفعال کنید',
                    technical='rpcbind running',
                    weight=6
                )
            else:
                return self._make_result(
                    id='ADV-083',
                    category='شبکه پیشرفته',
                    title='غیرفعال‌سازی سرویس‌های RPC',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='rpcbind نصب است اما فعال نیست',
                    evidence='rpcbind installed but inactive',
                    recommendation='تنظیمات صحیح است',
                    technical='rpcbind inactive',
                    weight=6
                )
        else:
            return self._make_result(
                id='ADV-083',
                category='شبکه پیشرفته',
                title='غیرفعال‌سازی سرویس‌های RPC',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='rpcbind نصب نیست',
                evidence='rpcbind not installed',
                recommendation='تنظیمات صحیح است',
                technical='rpcbind not installed',
                weight=6
            )
    
    def check_cron_at_restriction(self):
        """مورد ۸۴: محدودسازی دسترسی به cron و at"""
        # بررسی cron.allow
        cron_allow = self._file_exists('/etc/cron.allow')
        at_allow = self._file_exists('/etc/at.allow')
        
        if cron_allow and at_allow:
            return self._make_result(
                id='ADV-084',
                category='شبکه پیشرفته',
                title='محدودسازی دسترسی به cron و at',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='دسترسی به cron و at محدود شده است',
                evidence='cron.allow and at.allow exist',
                recommendation='تنظیمات صحیح است',
                technical='cron and at access restricted',
                weight=4
            )
        else:
            missing = []
            if not cron_allow:
                missing.append('cron.allow')
            if not at_allow:
                missing.append('at.allow')
            
            return self._make_result(
                id='ADV-084',
                category='شبکه پیشرفته',
                title='محدودسازی دسترسی به cron و at',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'فایل‌های زیر وجود ندارند: {", ".join(missing)}',
                evidence=f'Missing: {missing}',
                recommendation=f'{", ".join(missing)} را ایجاد کنید',
                technical=f'cron/at restrictions missing: {missing}',
                weight=4
            )