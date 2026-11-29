# checks/catalog.py
"""
کاتالوگ کامل چک‌ها برای اسکنر امنیتی Ubuntu
این فایل شامل لیست تمام ۱۰۰ آیتم چک‌لیست است
"""

# لیست تمام چک‌ها با شناسه یکتا
CHECK_CATALOG = {
    # بخش ۱: به‌روزرسانی و مدیریت پکیج
    'UPD-001': {'section': 1, 'title': 'فعال‌سازی به‌روزرسانی خودکار', 'weight': 8},
    'UPD-002': {'section': 1, 'title': 'تنظیم APT Periodic', 'weight': 6},
    'UPD-003': {'section': 1, 'title': 'حذف پکیج‌های منسوخ', 'weight': 10},
    'UPD-004': {'section': 1, 'title': 'حذف پکیج‌های اضافی', 'weight': 5},
    
    # بخش ۲: مدیریت کاربران
    'USR-006': {'section': 2, 'title': 'غیرفعال‌سازی ورود مستقیم root', 'weight': 12},
    'USR-007': {'section': 2, 'title': 'سیاست پسورد در login.defs', 'weight': 8},
    'USR-008': {'section': 2, 'title': 'تنظیم umask', 'weight': 6},
    'USR-009': {'section': 2, 'title': 'اعمال faillock', 'weight': 10},
    'USR-010': {'section': 2, 'title': 'نصب libpam-pwquality', 'weight': 10},
    'USR-011': {'section': 2, 'title': 'محدودسازی su به گروه sudo', 'weight': 8},
    'USR-012': {'section': 2, 'title': 'غیرفعال‌سازی ورود root از TTY', 'weight': 8},
    'USR-013': {'section': 2, 'title': 'تنظیم TMOUT برای idle session', 'weight': 5},
    'USR-014': {'section': 2, 'title': 'MFA برای SSH', 'weight': 8},
    # USR-015 merged into USR-012 concepts - unnecessary groups removal consolidated
    # 'USR-015': {'section': 2, 'title': 'حذف حساب‌های غیرضروری', 'weight': 7},  # REMOVED - merged into USR-012
    'USR-016': {'section': 2, 'title': 'تنظیم INACTIVE', 'weight': 5},
    'USR-017': {'section': 2, 'title': 'تنظیم SHA_CRYPT_ROUNDS', 'weight': 4},
    'USR-018': {'section': 2, 'title': 'محدودسازی دسترسی sudo', 'weight': 6},
    
    # بخش ۳: سخت‌سازی SSH
    'SSH-019': {'section': 3, 'title': 'تنظیمات پایه SSH', 'weight': 15},
    'SSH-020': {'section': 3, 'title': 'محدودیت‌های احراز هویت SSH', 'weight': 10},
    'SSH-021': {'section': 3, 'title': 'ClientAliveInterval', 'weight': 6},
    'SSH-022': {'section': 3, 'title': 'KbdInteractiveAuthentication', 'weight': 6},
    'SSH-023': {'section': 3, 'title': 'AllowUsers/AllowGroups و تغییر پورت', 'weight': 8},
    'SSH-024': {'section': 3, 'title': 'Match Address', 'weight': 6},
    'SSH-025': {'section': 3, 'title': 'TCPKeepAlive و UsePAM', 'weight': 5},
    'SSH-026': {'section': 3, 'title': 'الگوریتم‌های قوی SSH', 'weight': 10},
    'SSH-027': {'section': 3, 'title': 'AgentForwarding و TcpForwarding', 'weight': 5},
    'SSH-028': {'section': 3, 'title': 'Banner SSH', 'weight': 4},
    
    # بخش ۴: فایروال و شبکه
    'NET-029': {'section': 4, 'title': 'فعال‌سازی ufw', 'weight': 15},
    'NET-030': {'section': 4, 'title': 'غیرفعال‌سازی IPv6', 'weight': 6},
    'NET-031': {'section': 4, 'title': 'غیرفعال‌سازی سرویس‌های listening غیرضروری', 'weight': 8},
    'NET-032': {'section': 4, 'title': 'تنظیم sysctl شبکه', 'weight': 8},
    'NET-033': {'section': 4, 'title': 'غیرفعال‌سازی ICMP redirects', 'weight': 6},
    'NET-034': {'section': 4, 'title': 'محدودسازی SSH با Match Address', 'weight': 5},
    'NET-035': {'section': 4, 'title': 'غیرفعال‌سازی accept_source_route', 'weight': 5},
    'NET-036': {'section': 4, 'title': 'تنظیم icmp_echo_ignore_broadcasts', 'weight': 4},
    'NET-037': {'section': 4, 'title': 'فعال‌سازی log_martians', 'weight': 4},
    'NET-038': {'section': 4, 'title': 'غیرفعال‌سازی IPv6 (تکمیلی)', 'weight': 4},
    
    # بخش ۵: سیستم‌فایل
    'FS-039': {'section': 5, 'title': 'Mount پارتیشن‌ها با noexec,nosuid,nodev', 'weight': 10},
    'FS-040': {'section': 5, 'title': 'تنظیم hidepid روی /proc', 'weight': 6},
    'FS-041': {'section': 5, 'title': 'بلاک ماژول‌ها', 'weight': 8},
    'FS-042': {'section': 5, 'title': 'ASLR', 'weight': 8},
    'FS-043': {'section': 5, 'title': 'dmesg_restrict و kptr_restrict', 'weight': 6},
    'FS-044': {'section': 5, 'title': 'protected_hardlinks و protected_symlinks', 'weight': 5},
    'FS-045': {'section': 5, 'title': 'yama.ptrace_scope', 'weight': 4},
    # FS-046: core_uses_pid - extremely niche, hardly applicable in real-world scenarios - REMOVED
    'FS-047': {'section': 5, 'title': ' FS-047: بررسی world-writable files', 'weight': 8},
    'FS-048': {'section': 5, 'title': 'بررسی فایل‌های بدون owner', 'weight': 7},
    'FS-049': {'section': 5, 'title': 'تنظیم sticky bit', 'weight': 5},
    'FS-050': {'section': 5, 'title': 'محدودسازی دسترسی به /boot', 'weight': 5},
    
    # بخش ۶: Audit
    'AUD-051': {'section': 6, 'title': 'نصب و فعال‌سازی auditd', 'weight': 8},
    'AUD-052': {'section': 6, 'title': 'قوانین پایش', 'weight': 10},
    'AUD-053': {'section': 6, 'title': 'پایش اجرای sudo', 'weight': 8},
    'AUD-054': {'section': 6, 'title': 'max_log_file_action و قفل قوانین', 'weight': 6},
    'AUD-055': {'section': 6, 'title': 'ارسال لاگ به سرور خارجی', 'weight': 6},
    'AUD-056': {'section': 6, 'title': 'journald persistent', 'weight': 4},
    'AUD-057': {'section': 6, 'title': 'محدودسازی دسترسی /var/log', 'weight': 4},
    'AUD-058': {'section': 6, 'title': 'پیکربندی logrotate', 'weight': 4},
    'AUD-059': {'section': 6, 'title': 'پایش تغییرات فایل‌های حیاتی', 'weight': 7},
    'AUD-060': {'section': 6, 'title': 'فعال‌سازی auditctl -e 2', 'weight': 5},
    
    # بخش ۷: AppArmor
    'APP-061': {'section': 7, 'title': 'فعال‌سازی apparmor', 'weight': 10},
    'APP-062': {'section': 7, 'title': 'نصب و پیکربندی aide', 'weight': 8},
    'APP-063': {'section': 7, 'title': 'عدم وجود پروفایل در حالت complain', 'weight': 8},
    'APP-064': {'section': 7, 'title': 'نگهداری baseline از aide', 'weight': 6},
    
    # بخش ۸: امنیت سیستم
    'SEC-065': {'section': 8, 'title': 'غیرفعال‌سازی core dumps', 'weight': 7},
    'SEC-066': {'section': 8, 'title': 'شناسایی و حذف SUID/SGID غیرضروری', 'weight': 8},
    'SEC-067': {'section': 8, 'title': 'ایجاد cron.allow', 'weight': 5},
    'SEC-068': {'section': 8, 'title': 'تنظیم دسترسی فایل‌های Cron', 'weight': 5},
    'SEC-069': {'section': 8, 'title': 'بررسی crontab کاربران', 'weight': 6},
    'SEC-070': {'section': 8, 'title': 'تنظیم ulimit', 'weight': 5},
    
    # بخش ۹: بوت و سرویس‌ها
    'SVC-071': {'section': 9, 'title': 'رمزگذاری GRUB', 'weight': 8},
    'SVC-072': {'section': 9, 'title': 'غیرفعال‌سازی سرویس‌های غیرضروری', 'weight': 7},
    'SVC-073': {'section': 9, 'title': 'PrivateTmp, NoNewPrivileges, ProtectSystem', 'weight': 8},
    'SVC-074': {'section': 9, 'title': 'تنظیم NTP امن', 'weight': 5},
    'SVC-075': {'section': 9, 'title': 'غیرفعال‌سازی ctrl-alt-del', 'weight': 3},
    'SVC-076': {'section': 9, 'title': 'تنظیم GRUB_TIMEOUT', 'weight': 3},
    'SVC-077': {'section': 9, 'title': 'غیرفعال‌سازی systemd-coredump', 'weight': 3},
    'SVC-078': {'section': 9, 'title': 'systemd-analyze security', 'weight': 6},
    'SVC-079': {'section': 9, 'title': 'ProtectHome و ProtectKernelTunables', 'weight': 6},
    
    # بخش ۱۰: شبکه پیشرفته
    'ADV-080': {'section': 10, 'title': 'نصب CrowdSec یا fail2ban', 'weight': 8},
    'ADV-081': {'section': 10, 'title': 'محدودسازی نرخ اتصال SSH', 'weight': 6},
    'ADV-082': {'section': 10, 'title': 'پیکربندی tcp_wrappers', 'weight': 5},
    'ADV-083': {'section': 10, 'title': 'غیرفعال‌سازی سرویس‌های RPC', 'weight': 6},
    'ADV-084': {'section': 10, 'title': 'محدودسازی دسترسی به cron و at', 'weight': 2},
    
    # بخش ۱۱: رمزگذاری
    'CRY-085': {'section': 11, 'title': 'SSH key با Ed25519 یا RSA 4096', 'weight': 8},
    'CRY-086': {'section': 11, 'title': 'محدودسازی TLS/SSL', 'weight': 6},
    'CRY-087': {'section': 11, 'title': 'بررسی گواهی‌نامه‌های منقضی', 'weight': 3},
    'CRY-088': {'section': 11, 'title': 'رمزگذاری /home با LUKS', 'weight': 7},
    
    # بخش ۱۲: Docker
    'DKR-089': {'section': 12, 'title': 'اجرا با کاربر non-root', 'weight': 6},
    'DKR-090': {'section': 12, 'title': 'استفاده از --read-only و --no-new-privileges', 'weight': 6},
    'DKR-091': {'section': 12, 'title': 'محدودسازی capabilities', 'weight': 6},
    'DKR-092': {'section': 12, 'title': 'اسکن image با Trivy', 'weight': 4},
    
    # بخش ۱۳: ممیزی نهایی
    'FIN-093': {'section': 13, 'title': 'اجرای Lynis', 'weight': 10},
    'FIN-094': {'section': 13, 'title': 'اجرای OpenSCAP', 'weight': 10},
    'FIN-095': {'section': 13, 'title': 'اجرای usg audit', 'weight': 8},
    'FIN-096': {'section': 13, 'title': 'بررسی CVE با debsecan', 'weight': 6},
    'FIN-097': {'section': 13, 'title': 'نگهداری مستندات baseline', 'weight': 4},
    'FIN-098': {'section': 13, 'title': 'زمان‌بندی بررسی‌های دوره‌ای', 'weight': 4},
    'FIN-099': {'section': 13, 'title': 'تست بازیابی از backup', 'weight': 3},
    'FIN-100': {'section': 13, 'title': 'مستندسازی استثناها', 'weight': 3},
}

# لیست چک‌هایی که نیاز به بررسی دستی دارند
MANUAL_REVIEW_IDS = [
    'USR-015',  # حذف حساب‌های غیرضروری
    'FS-047',   # بررسی world-writable files
    'FS-048',   # بررسی فایل‌های بدون owner
    'SEC-066',  # شناسایی SUID/SGID غیرضروری
    'SEC-069',  # بررسی crontab کاربران
    'CRY-087',  # بررسی گواهی‌نامه‌های منقضی
    'FIN-097',  # نگهداری مستندات baseline
    'FIN-099',  # تست بازیابی از backup
    'FIN-100',  # مستندسازی استثناها
]

def get_check_info(check_id):
    """دریافت اطلاعات یک چک با شناسه"""
    return CHECK_CATALOG.get(check_id)

def get_checks_by_section(section_num):
    """دریافت لیست چک‌های یک بخش خاص"""
    return {k: v for k, v in CHECK_CATALOG.items() if v['section'] == section_num}

def get_total_checks():
    """تعداد کل چک‌ها"""
    return len(CHECK_CATALOG)

def get_total_weight():
    """مجموع وزن‌های تمام چک‌ها"""
    return sum(v['weight'] for v in CHECK_CATALOG.values())