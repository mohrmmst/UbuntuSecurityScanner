# checks/section5_filesystem.py
from .base_check import BaseCheck, CheckStatus, Severity
import re

class FileSystemCheck(BaseCheck):
    """بررسی‌های بخش ۵: سیستم‌فایل و Kernel"""
    
    def run(self) -> list:
        results = []
        
        # چک ۳۹: Mount پارتیشن‌ها با noexec,nosuid,nodev
        results.append(self.check_mount_options())
        
        # چک ۴۰: تنظیم hidepid روی /proc
        results.append(self.check_hidepid())
        
        # چک ۴۱: بلاک ماژول‌ها
        results.append(self.check_module_block())
        
        # چک ۴۲: ASLR
        results.append(self.check_aslr())
        
        # چک ۴۳: dmesg_restrict و kptr_restrict
        results.append(self.check_dmesg_kptr())
        
        # چک ۴۴: protected_hardlinks و protected_symlinks
        results.append(self.check_protected_links())
        
        # چک ۴۵: yama.ptrace_scope
        results.append(self.check_ptrace_scope())
        
        # چک ۴۶: core_uses_pid
        results.append(self.check_core_uses_pid())
        
        # چک ۴۷: بررسی world-writable files
        results.append(self.check_world_writable())
        
        # چک ۴۸: بررسی فایل‌های بدون owner
        results.append(self.check_no_owner_files())
        
        # چک ۴۹: تنظیم sticky bit
        results.append(self.check_sticky_bit())
        
        # چک ۵۰: محدودسازی دسترسی به /boot
        results.append(self.check_boot_permissions())
        
        return results
    
    def check_mount_options(self):
        """مورد ۳۹: Mount پارتیشن‌ها با noexec,nosuid,nodev"""
        fstab = self._read_file('/etc/fstab')
        
        if not fstab:
            return self._make_result(
                id='FS-039',
                category='سیستم‌فایل',
                title='Mount پارتیشن‌ها با noexec,nosuid,nodev',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='فایل /etc/fstab قابل خواندن نیست',
                evidence='Cannot read /etc/fstab',
                recommendation='بررسی دسترسی به /etc/fstab',
                technical='Permission denied',
                weight=10
            )
        
        mount_points = ['/tmp', '/var/tmp', '/dev/shm']
        missing_options = []
        
        for mount in mount_points:
            found = False
            for line in fstab.split('\n'):
                if line.strip() and not line.startswith('#'):
                    parts = line.split()
                    if len(parts) >= 4 and parts[1] == mount:
                        options = parts[3].split(',')
                        if 'noexec' in options and 'nosuid' in options and 'nodev' in options:
                            found = True
                            break
            
            if not found:
                missing_options.append(mount)
        
        if not missing_options:
            return self._make_result(
                id='FS-039',
                category='سیستم‌فایل',
                title='Mount پارتیشن‌ها با noexec,nosuid,nodev',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تمام پارتیشن‌های حساس با گزینه‌های امنیتی mount شده‌اند',
                evidence='/tmp, /var/tmp, /dev/shm mounted with noexec,nosuid,nodev',
                recommendation='تنظیمات صحیح است',
                technical='Secure mount options configured',
                weight=10
            )
        else:
            return self._make_result(
                id='FS-039',
                category='سیستم‌فایل',
                title='Mount پارتیشن‌ها با noexec,nosuid,nodev',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'پارتیشن‌های زیر گزینه‌های امنیتی ندارند: {", ".join(missing_options)}',
                evidence=f'Missing options for: {missing_options}',
                recommendation=f'گزینه‌های noexec,nosuid,nodev را به {", ".join(missing_options)} در /etc/fstab اضافه کنید',
                technical=f'Missing mount options for: {missing_options}',
                weight=10
            )
    
    def check_hidepid(self):
        """مورد ۴۰: تنظیم hidepid روی /proc"""
        mount_output = self._exec("mount | grep /proc")
        
        if mount_output and 'hidepid=2' in mount_output:
            return self._make_result(
                id='FS-040',
                category='سیستم‌فایل',
                title='تنظیم hidepid روی /proc',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='hidepid=2 روی /proc تنظیم شده است',
                evidence='hidepid=2 in /proc mount options',
                recommendation='تنظیمات صحیح است',
                technical='hidepid=2 configured',
                weight=6
            )
        else:
            return self._make_result(
                id='FS-040',
                category='سیستم‌فایل',
                title='تنظیم hidepid روی /proc',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary='hidepid روی /proc تنظیم نشده است',
                evidence='hidepid not set',
                recommendation='hidepid=2 را به mount options /proc در /etc/fstab اضافه کنید',
                technical='hidepid not configured',
                weight=6
            )
    
    def check_module_block(self):
        """مورد ۴۱: بلاک ماژول‌ها"""
        modules = ['usb-storage', 'cramfs', 'hfs', 'squashfs', 'udf', 'fat', 'freevxfs', 'jffs2']
        blocked = []
        
        for module in modules:
            modprobe_d = self._exec(f"find /etc/modprobe.d -name '*.conf' -exec grep -l 'install {module} /bin/true' {{}} \\; 2>/dev/null")
            if modprobe_d:
                blocked.append(module)
        
        if len(blocked) == len(modules):
            return self._make_result(
                id='FS-041',
                category='سیستم‌فایل',
                title='بلاک ماژول‌ها',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='تمام ماژول‌های خطرناک بلاک شده‌اند',
                evidence=f'All {len(modules)} modules blocked',
                recommendation='تنظیمات صحیح است',
                technical='All dangerous modules blocked',
                weight=8
            )
        else:
            missing = [m for m in modules if m not in blocked]
            return self._make_result(
                id='FS-041',
                category='سیستم‌فایل',
                title='بلاک ماژول‌ها',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary=f'ماژول‌های زیر بلاک نشده‌اند: {", ".join(missing)}',
                evidence=f'Not blocked: {missing}',
                recommendation=f'ماژول‌های {", ".join(missing)} را در /etc/modprobe.d بلاک کنید',
                technical=f'Modules not blocked: {missing}',
                weight=8
            )
    
    def check_aslr(self):
        """مورد ۴۲: ASLR"""
        output = self._exec("sysctl kernel.randomize_va_space 2>/dev/null")
        
        if output and 'kernel.randomize_va_space = 2' in output:
            return self._make_result(
                id='FS-042',
                category='Kernel',
                title='ASLR',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ASLR فعال است (مقدار ۲)',
                evidence='kernel.randomize_va_space=2',
                recommendation='تنظیمات صحیح است',
                technical='ASLR enabled with full randomization',
                weight=8
            )
        else:
            return self._make_result(
                id='FS-042',
                category='Kernel',
                title='ASLR',
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                summary='ASLR غیرفعال یا مقدار آن صحیح نیست',
                evidence=f'kernel.randomize_va_space={output}',
                recommendation='kernel.randomize_va_space=2 را به /etc/sysctl.conf اضافه کنید',
                technical='ASLR not properly configured',
                weight=8
            )
    
    def check_dmesg_kptr(self):
        """مورد ۴۳: dmesg_restrict و kptr_restrict"""
        checks = {
            'kernel.dmesg_restrict': '1',
            'kernel.kptr_restrict': '2'
        }
        
        failed = []
        for key, expected in checks.items():
            output = self._exec(f"sysctl {key} 2>/dev/null")
            if output and expected in output:
                pass
            else:
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='FS-043',
                category='Kernel',
                title='dmesg_restrict و kptr_restrict',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='dmesg_restrict و kptr_restrict به درستی تنظیم شده‌اند',
                evidence='dmesg_restrict=1, kptr_restrict=2',
                recommendation='تنظیمات صحیح است',
                technical='Kernel restrictions configured',
                weight=6
            )
        else:
            return self._make_result(
                id='FS-043',
                category='Kernel',
                title='dmesg_restrict و kptr_restrict',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation=f'{", ".join(failed)} را در /etc/sysctl.conf تنظیم کنید',
                technical=f'Kernel restrictions issues: {failed}',
                weight=6
            )
    
    def check_protected_links(self):
        """مورد ۴۴: protected_hardlinks و protected_symlinks"""
        checks = {
            'fs.protected_hardlinks': '1',
            'fs.protected_symlinks': '1'
        }
        
        failed = []
        for key, expected in checks.items():
            output = self._exec(f"sysctl {key} 2>/dev/null")
            if output and expected in output:
                pass
            else:
                failed.append(key)
        
        if not failed:
            return self._make_result(
                id='FS-044',
                category='Kernel',
                title='protected_hardlinks و protected_symlinks',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='حفاظت از hardlinks و symlinks فعال است',
                evidence='protected_hardlinks=1, protected_symlinks=1',
                recommendation='تنظیمات صحیح است',
                technical='Hardlink and symlink protection enabled',
                weight=5
            )
        else:
            return self._make_result(
                id='FS-044',
                category='Kernel',
                title='protected_hardlinks و protected_symlinks',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'موارد زیر نیاز به اصلاح دارند: {", ".join(failed)}',
                evidence=f'Issues: {failed}',
                recommendation=f'{", ".join(failed)} را در /etc/sysctl.conf تنظیم کنید',
                technical=f'Link protection issues: {failed}',
                weight=5
            )
    
    def check_ptrace_scope(self):
        """مورد ۴۵: yama.ptrace_scope"""
        output = self._exec("sysctl kernel.yama.ptrace_scope 2>/dev/null")
        
        if output and 'kernel.yama.ptrace_scope = 1' in output:
            return self._make_result(
                id='FS-045',
                category='Kernel',
                title='yama.ptrace_scope',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='ptrace_scope=1 (محدود)',
                evidence='kernel.yama.ptrace_scope=1',
                recommendation='تنظیمات صحیح است',
                technical='ptrace restricted',
                weight=4
            )
        else:
            return self._make_result(
                id='FS-045',
                category='Kernel',
                title='yama.ptrace_scope',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='ptrace_scope محدود نیست',
                evidence='ptrace_scope not set to 1',
                recommendation='kernel.yama.ptrace_scope=1 را به /etc/sysctl.conf اضافه کنید',
                technical='ptrace not restricted',
                weight=4
            )
    
    def check_core_uses_pid(self):
        """مورد ۴۶: core_uses_pid"""
        output = self._exec("sysctl kernel.core_uses_pid 2>/dev/null")
        
        if output and 'kernel.core_uses_pid = 1' in output:
            return self._make_result(
                id='FS-046',
                category='Kernel',
                title='core_uses_pid',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='core_uses_pid=1',
                evidence='kernel.core_uses_pid=1',
                recommendation='تنظیمات صحیح است',
                technical='core_uses_pid enabled',
                weight=3
            )
        else:
            return self._make_result(
                id='FS-046',
                category='Kernel',
                title='core_uses_pid',
                status=CheckStatus.WARNING,
                severity=Severity.LOW,
                summary='core_uses_pid غیرفعال است (اختیاری)',
                evidence='core_uses_pid not set to 1',
                recommendation='kernel.core_uses_pid=1 را به /etc/sysctl.conf اضافه کنید',
                technical='core_uses_pid disabled',
                weight=3
            )
    
    def check_world_writable(self):
        """مورد ۴۷: بررسی world-writable files"""
        output = self._exec("find / -xdev \( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \) -ls 2>/dev/null | head -20")
        
        if not output:
            return self._make_result(
                id='FS-047',
                category='سیستم‌فایل',
                title='بررسی world-writable files',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ فایل world-writable یافت نشد',
                evidence='No world-writable files found',
                recommendation='تنظیمات صحیح است',
                technical='No world-writable files',
                weight=8
            )
        else:
            count = len(output.split('\n'))
            return self._make_result(
                id='FS-047',
                category='سیستم‌فایل',
                title='بررسی world-writable files',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary=f'{count} فایل world-writable یافت شد',
                evidence=f'First 20 files: {output}',
                recommendation='فایل‌های world-writable را بررسی و دسترسی آن‌ها را محدود کنید',
                technical=f'{count} world-writable files found',
                weight=8
            )
    
    def check_no_owner_files(self):
        """مورد ۴۸: بررسی فایل‌های بدون owner"""
        output = self._exec("find / -xdev \( -nouser -o -nogroup \) -ls 2>/dev/null | head -20")
        
        if not output:
            return self._make_result(
                id='FS-048',
                category='سیستم‌فایل',
                title='بررسی فایل‌های بدون owner',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='هیچ فایل بدون owner یافت نشد',
                evidence='No files without owner',
                recommendation='تنظیمات صحیح است',
                technical='No orphaned files',
                weight=7
            )
        else:
            count = len(output.split('\n'))
            return self._make_result(
                id='FS-048',
                category='سیستم‌فایل',
                title='بررسی فایل‌های بدون owner',
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                summary=f'{count} فایل بدون owner یافت شد',
                evidence=f'First 20 files: {output}',
                recommendation='فایل‌های بدون owner را بررسی و مالک مناسب برای آن‌ها تعیین کنید',
                technical=f'{count} files without owner found',
                weight=7
            )
    
    def check_sticky_bit(self):
        """مورد ۴۹: تنظیم sticky bit"""
        dirs = ['/tmp', '/var/tmp']
        missing_sticky = []
        
        for dir_path in dirs:
            output = self._exec(f"ls -ld {dir_path} 2>/dev/null")
            if output and 't' in output:
                pass
            else:
                missing_sticky.append(dir_path)
        
        if not missing_sticky:
            return self._make_result(
                id='FS-049',
                category='سیستم‌فایل',
                title='تنظیم sticky bit',
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                summary='sticky bit روی /tmp و /var/tmp تنظیم شده است',
                evidence='sticky bit set on /tmp and /var/tmp',
                recommendation='تنظیمات صحیح است',
                technical='Sticky bit configured',
                weight=5
            )
        else:
            return self._make_result(
                id='FS-049',
                category='سیستم‌فایل',
                title='تنظیم sticky bit',
                status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                summary=f'sticky bit روی {", ".join(missing_sticky)} تنظیم نشده است',
                evidence=f'Missing sticky bit on: {missing_sticky}',
                recommendation=f'chmod +t {", ".join(missing_sticky)} را اجرا کنید',
                technical=f'Sticky bit missing on: {missing_sticky}',
                weight=5
            )
    
    def check_boot_permissions(self):
        """مورد ۵۰: محدودسازی دسترسی به /boot"""
        output = self._exec("ls -ld /boot 2>/dev/null")
        
        if output:
            perms = output.split()[0]
            if perms == 'drwx------' or perms == 'drwxr-x---' or perms == 'drwx--x---':
                return self._make_result(
                    id='FS-050',
                    category='سیستم‌فایل',
                    title='محدودسازی دسترسی به /boot',
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    summary='دسترسی به /boot به درستی محدود شده است',
                    evidence=f'Permissions: {perms}',
                    recommendation='تنظیمات صحیح است',
                    technical='Boot directory permissions OK',
                    weight=5
                )
            else:
                return self._make_result(
                    id='FS-050',
                    category='سیستم‌فایل',
                    title='محدودسازی دسترسی به /boot',
                    status=CheckStatus.FAIL,
                    severity=Severity.MEDIUM,
                    summary=f'دسترسی به /boot محدود نیست ({perms})',
                    evidence=f'Permissions: {perms}',
                    recommendation='دسترسی به /boot را به 700 یا 750 محدود کنید',
                    technical=f'Boot directory permissions: {perms}',
                    weight=5
                )
        else:
            return self._make_result(
                id='FS-050',
                category='سیستم‌فایل',
                title='محدودسازی دسترسی به /boot',
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                summary='نمی‌توان دسترسی به /boot را بررسی کرد',
                evidence='Cannot access /boot',
                recommendation='دسترسی به /boot را به 700 یا 750 محدود کنید',
                technical='Cannot check /boot permissions',
                weight=5
            )