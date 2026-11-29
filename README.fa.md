<div align="center" dir="rtl">

# 🛡️ Ubuntu Security Scanner

**بررسی امنیت سرورهای اوبونتو و دبیان**

[فارسی](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/README.fa.md) · [English](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/README.md) · [دانلود](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/tag/v1.0)

![نمای متحرک برنامه](docs/images/scanner-demo.gif)

</div>

## معرفی

Ubuntu Security Scanner یک برنامهٔ دسکتاپ ویندوزی برای بررسی تنظیمات امنیتی سرورهای Ubuntu و Debian از طریق SSH است. برنامه نتیجهٔ بررسی‌ها را دسته‌بندی می‌کند، یک امتیاز وزنی محاسبه می‌کند و گزارش HTML و JSON می‌سازد.

## تصاویر

**نمای کامل برنامه**

![رابط فارسی برنامه](docs/images/scanner-fa.png)

**نمونهٔ گزارش امنیتی**

![نمونه گزارش](docs/images/report.png)

انیمیشن از تصویر برنامه ساخته شده و ضبطِ اجرای اسکن نیست. همچنین [فایل HTML گزارش نمونه](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/docs/sample-report.html) با داده‌های ساختگی در مخزن قرار دارد؛ برای دیدن آن به‌شکل صفحهٔ وب، فایل را دانلود و روی سیستم خود باز کنید.

## امکانات

- اتصال SSH با رمز عبور یا کلید خصوصی پشتیبانی‌شده.
- بررسی به‌روزرسانی‌ها، کاربران، SSH، شبکه، فایل‌سیستم، حسابرسی، سرویس‌ها، رمزنگاری و کانتینرها.
- نمایش وضعیت‌های ایمن، هشدار، ناموفق، اطلاعاتی و غیرقابل‌اعمال همراه با شواهد و پیشنهادها در صورت وجود.
- تولید گزارش HTML و JSON.
- پنج تم رنگی با حالت روز و شب.
- رابط فارسی و ترجمهٔ انگلیسی **ناقص**؛ بعضی پیام‌ها و نتایج اسکن فارسی می‌مانند.

## دانلود و اجرا

نسخهٔ مناسب را از [صفحهٔ انتشار ۱٫۰](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/tag/v1.0) دریافت کنید:

- [دانلود ویندوز ۳۲ بیتی](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/download/v1.0/UbuntuSecurityScanner-v1.0-win32.zip)
- [دانلود ویندوز ۶۴ بیتی](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/download/v1.0/UbuntuSecurityScanner-v1.0-win64.zip)

فایل ZIP را کامل استخراج و فایل اجرایی داخل پوشه را باز کنید. پوشهٔ `_internal` باید کنار فایل اجرایی بماند. برای ویندوز ۳۲ بیتی، نسخهٔ ۳۲ بیتی را انتخاب کنید.

## اجرای کد منبع

به ویندوز، Python 3.11 و Tk نیاز دارید. در PowerShell و داخل پوشهٔ پروژه اجرا کنید:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

آدرس سرور، پورت SSH، نام کاربری و رمز عبور یا کلید را وارد کنید؛ سپس وصل شوید و بررسی را شروع کنید. گزارش‌ها در پوشهٔ `UbuntuSecurityReports` کنار فایل اجرایی یا در پوشهٔ کاری اجرای کد منبع ذخیره می‌شوند.

## ساخت نسخهٔ ۳۲ بیتی

Python 3.11 نسخهٔ **۳۲ بیتی** را نصب و این دستورها را اجرا کنید:

```powershell
py -3.11-32 -m venv .venv-x86
.\.venv-x86\Scripts\python.exe -m pip install -r requirements-x86.txt
.\.venv-x86\Scripts\python.exe build_x86.py
```

پوشهٔ کامل خروجی `dist_x86/UbuntuSecurityScanner-x86` است. اسکریپت برای ساخت این نسخه به پایتون ۳۲ بیتی نیاز دارد و آیکون و فونت‌ها را از `assets` برمی‌دارد.

## نکات امنیتی و محدودیت‌ها

- فقط سرورهایی را بررسی کنید که اجازهٔ بررسی آن‌ها را دارید. بعضی بررسی‌ها به دسترسی مناسب حساب و sudo نیاز دارند.
- پیاده‌سازی فعلی SSH کلید میزبان ناشناخته را خودکار می‌پذیرد؛ پیش از ورود اطلاعات، هویت سرور و شبکه را جداگانه تأیید کنید.
- امتیاز خلاصه‌ای از بررسی‌هاست و تضمین امنیت یا گواهی انطباق نیست. یافته‌ها و شواهد را دستی بررسی کنید.
- گزارش‌ها ممکن است اطلاعات حساس سرور داشته باشند؛ پیش از اشتراک‌گذاری آن‌ها را بازبینی کنید.
- باز شدن نسخهٔ ۳۲ بیتی روی ویندوز ۶۴ بیتی آزمایش شده، اما هنوز روی ویندوز ۳۲ بیتی واقعی آزمایش نشده است.

## ساختار پروژه

| مسیر | کاربرد |
| --- | --- |
| `main.py` و `ui/` | نقطهٔ شروع برنامه و رابط کاربری |
| `checks/` و `scanner_engine.py` | بررسی‌ها و مدیریت اسکن |
| `ssh_manager.py` | اتصال و اجرای دستورها از طریق SSH |
| `report/` و `utils/` | تولید گزارش و امتیازدهی |
| `assets/` و `docs/` | فونت، آیکون، تصاویر و گزارش نمونه |
