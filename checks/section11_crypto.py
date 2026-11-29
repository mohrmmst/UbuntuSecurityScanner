# checks/section11_crypto.py
from .base_check import BaseCheck, CheckStatus, Severity
import os

class CryptoCheck(BaseCheck):
    """بررسی‌های بخش ۱۱: رمزگذاری و گواهی‌نامه"""
    
    def run(self) -> list:
        results = []
        
        # چک ۸۵: SSH key با Ed25519 یا RSA 4096
        results.append(self.check_ssh_keys())
        
        # چک ۸۶: محدودسازی TLS/SSL
        results.append(self.check_tls_ssl())
        
        # چک ۸۷: بررسی گواهی‌نامه‌های منقضی
        results.append(self.check_certificates())
        
        # چک ۸۸: رمزگذاری /home با LUKS
        results.append(self.check_luks())
        
        return results
    
    def check_ssh_keys(self):
        # Public key fingerprints only; private keys are never read.
        output = self._exec("find /root/.ssh /home -type f \( -name '*.pub' -o -name 'authorized_keys' \) -exec ssh-keygen -l -f {} \;")
        lines = output.splitlines()
        weak = [line for line in lines if not ('(ED25519)' in line or ('(RSA)' in line and line.split()[0].isdigit() and int(line.split()[0]) >= 4096))]
        return self.verdict('CRY-085', CheckStatus.FAIL if weak else CheckStatus.WARNING,
            output or 'No public keys located',
            'کلیدهای عمومی و authorized_keys بررسی شد؛ مسیرهای سفارشی و تنظیمات کاربران باید جداگانه تأیید شوند')
    
    def check_tls_ssl(self):
        """مورد ۸۶: محدودسازی TLS/SSL"""
        # بررسی OpenSSL cipher suites
        openssl_conf = self._read_file('/etc/ssl/openssl.cnf')
        
        if not openssl_conf:
            return self._make_result(
                id='CRY-086',
                category='رمزگذاری',
                title='محدودسازی TLS/SSL',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='فایل openssl.cnf قابل خواندن نیست',
                evidence='Cannot read /etc/ssl/openssl.cnf',
                recommendation='بررسی دسترسی به openssl.cnf',
                technical='Permission denied',
                weight=6
            )
        
        # بررسی وجود TLS 1.0/1.1
        if 'TLSv1.0' in openssl_conf or 'TLSv1.1' in openssl_conf:
            return self._make_result(
                id='CRY-086',
                category='رمزگذاری',
                title='محدودسازی TLS/SSL',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='TLS 1.0/1.1 در OpenSSL فعال است',
                evidence='TLSv1.0/TLSv1.1 found in openssl.cnf',
                recommendation='TLS 1.0 و 1.1 را غیرفعال کنید و فقط TLS 1.2/1.3 را فعال نگه دارید',
                technical='Weak TLS versions enabled',
                weight=6
            )
        else:
            return self._make_result(
                id='CRY-086',
                category='رمزگذاری',
                title='محدودسازی TLS/SSL',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='TLS 1.0/1.1 در OpenSSL غیرفعال است',
                evidence='No TLSv1.0/TLSv1.1 found in openssl.cnf',
                recommendation='تنظیمات صحیح است',
                technical='Weak TLS versions disabled',
                weight=6
            )
    
    def check_certificates(self):
        import shlex
        certs = self._exec("find /etc/ssl -type f \( -name '*.crt' -o -name '*.pem' \) -print")
        expired, unreadable, checked = [], [], 0
        for cert in certs.splitlines():
            quoted = shlex.quote(cert)
            state = self._exec(f"if openssl x509 -in {quoted} -noout >/dev/null 2>&1; then if openssl x509 -in {quoted} -noout -checkend 0 >/dev/null 2>&1; then echo VALID; else echo EXPIRED; fi; else echo UNREADABLE; fi")
            if state == 'EXPIRED':
                expired.append(cert)
            elif state != 'VALID':
                unreadable.append(cert)
            checked += 1
        status = CheckStatus.FAIL if expired else (CheckStatus.WARNING if unreadable or not checked else CheckStatus.PASS)
        return self._make_result(id='CRY-087', category='رمزگذاری', title='بررسی انقضای گواهی‌نامه‌های /etc/ssl',
            status=status, severity=Severity.HIGH, summary=f'بررسی: {checked}؛ منقضی: {len(expired)}؛ نامشخص: {len(unreadable)}',
            evidence='Expired: '+repr(expired)+'; Unreadable: '+repr(unreadable),
            recommendation='گواهی‌های منقضی را تعویض کنید؛ فایل‌های bundle و مسیرهای خارج از /etc/ssl نیازمند بررسی جدا هستند',
            technical='openssl x509 -checkend 0; only first certificate in each PEM file', weight=5)
    
    def check_luks(self):
        """مورد ۸۸: رمزگذاری /home با LUKS"""
        # بررسی پارتیشن‌های LUKS
        luks = self._exec("lsblk -f 2>/dev/null | grep 'crypto_LUKS'")
        
        if luks:
            return self._make_result(
                id='CRY-088',
                category='رمزگذاری',
                title='رمزگذاری /home با LUKS',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='پارتیشن LUKS یافت شد',
                evidence='crypto_LUKS partition found',
                recommendation='تنظیمات صحیح است',
                technical='LUKS encryption configured',
                weight=7
            )
        else:
            return self._make_result(
                id='CRY-088',
                category='رمزگذاری',
                title='رمزگذاری /home با LUKS',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='هیچ پارتیشن LUKS یافت نشد (اختیاری)',
                evidence='No LUKS partitions found',
                recommendation='در صورت نیاز، /home یا دایرکتوری‌های حساس را با LUKS رمزگذاری کنید',
                technical='LUKS encryption not configured',
                weight=7
            )