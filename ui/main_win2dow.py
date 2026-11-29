# ui/main_window.py
import customtkinter as ctk
from tkinter import messagebox, filedialog
import threading
import os
import sys
from datetime import datetime

# اضافه کردن مسیر پروژه
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ssh_manager import SSHManager
from scanner_engine import ScannerEngine
from report.html_generator import HTMLReportGenerator
from report.json_generator import JSONReportGenerator
from utils.scoring import calculate_score, get_score_label, get_status_counts
from checks.base_check import CheckStatus, Severity


class MainWindow(ctk.CTk):
    """پنجره اصلی برنامه با تم آبی - مشابه نمونه ویندوزی"""
    
    def __init__(self):
        super().__init__()
        
        # تنظیمات پنجره
        self.title("🛡 Ubuntu Security Scanner")
        self.geometry("1280x860")
        self.minsize(1050, 700)
        
        # تنظیم تم آبی
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # متغیرهای اصلی
        self.ssh_manager = None
        self.is_connected = False
        self.scan_results = None
        self.scan_score = 0
        self.scan_label = ""
        self.last_report_path = None
        self.language = "fa"
        
        # مسیر گزارش‌ها
        base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath('.')
        self.report_dir = os.path.join(base_dir, 'UbuntuSecurityReports')
        os.makedirs(self.report_dir, exist_ok=True)
        
        # ایجاد UI
        self.create_widgets()
        self.center_window()
        self.protocol("WM_DELETE_WINDOW", self.on_closing)
    
    def center_window(self):
        self.update_idletasks()
        width = self.winfo_width()
        height = self.winfo_height()
        x = (self.winfo_screenwidth() // 2) - (width // 2)
        y = (self.winfo_screenheight() // 2) - (height // 2)
        self.geometry(f'{width}x{height}+{x}+{y}')
    
    def create_widgets(self):
        """ساخت ویجت‌های UI - مشابه نمونه ویندوزی"""
        
        # فریم اصلی
        main_frame = ctk.CTkFrame(self, fg_color="transparent")
        main_frame.pack(fill="both", expand=True, padx=22, pady=22)
        
        # ===== HEADER =====
        header_frame = ctk.CTkFrame(main_frame, fg_color="transparent", height=70)
        header_frame.pack(fill="x", pady=(0, 15))
        
        # عنوان
        title_label = ctk.CTkLabel(
            header_frame,
            text="🛡 Windows Security Auditor v1.4",
            font=("Arial", 26, "bold")
        )
        title_label.pack(side="left")
        
        # وضعیت کلی
        self.overall_status = ctk.CTkLabel(
            header_frame,
            text="⚪ آماده",
            font=("Arial", 14, "bold"),
            text_color="#7F9B8B"
        )
        self.overall_status.pack(side="right")
        
        # ===== CONTENT =====
        content_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        content_frame.pack(fill="both", expand=True)
        
        # ===== LEFT PANEL - Connection =====
        left_panel = ctk.CTkFrame(content_frame, width=380, corner_radius=15)
        left_panel.pack(side="left", fill="both", expand=False, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        self.create_connection_panel(left_panel)
        self.create_status_panel(left_panel)
        
        # ===== RIGHT PANEL - Results =====
        right_panel = ctk.CTkFrame(content_frame, corner_radius=15)
        right_panel.pack(side="right", fill="both", expand=True)
        
        self.create_results_panel(right_panel)
    
    def create_connection_panel(self, parent):
        """پنل اتصال - سمت چپ"""
        
        conn_frame = ctk.CTkFrame(parent, corner_radius=15)
        conn_frame.pack(fill="x", padx=15, pady=10)
        
        # عنوان
        ctk.CTkLabel(
            conn_frame,
            text="🔗 اتصال به سرور",
            font=("Arial", 18, "bold")
        ).pack(pady=(15, 10))
        
        # فیلدها
        fields_frame = ctk.CTkFrame(conn_frame, fg_color="transparent")
        fields_frame.pack(fill="x", padx=15)
        
        # Host
        ctk.CTkLabel(fields_frame, text="آدرس سرور (IP):", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.host_entry = ctk.CTkEntry(fields_frame, placeholder_text="192.168.1.100", width=320, height=35)
        self.host_entry.pack(pady=(0, 8))
        self.host_entry.insert(0, "192.168.110.100")
        
        # Port
        ctk.CTkLabel(fields_frame, text="پورت:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.port_entry = ctk.CTkEntry(fields_frame, placeholder_text="22", width=320, height=35)
        self.port_entry.insert(0, "22")
        self.port_entry.pack(pady=(0, 8))
        
        # Username
        ctk.CTkLabel(fields_frame, text="نام کاربری:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.user_entry = ctk.CTkEntry(fields_frame, placeholder_text="username", width=320, height=35)
        self.user_entry.pack(pady=(0, 8))
        self.user_entry.insert(0, "vpn")
        
        # Password
        ctk.CTkLabel(fields_frame, text="رمز عبور:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.pass_entry = ctk.CTkEntry(fields_frame, placeholder_text="********", show="*", width=320, height=35)
        self.pass_entry.pack(pady=(0, 8))
        
        # SSH Key
        ctk.CTkLabel(fields_frame, text="فایل کلید SSH:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        key_frame = ctk.CTkFrame(fields_frame, fg_color="transparent")
        key_frame.pack(fill="x", pady=(0, 10))
        
        self.key_entry = ctk.CTkEntry(key_frame, placeholder_text="مسیر فایل کلید", width=240, height=35)
        self.key_entry.pack(side="left", padx=(0, 5))
        
        self.browse_btn = ctk.CTkButton(
            key_frame,
            text="📁 انتخاب",
            width=70,
            height=35,
            command=self.browse_key_file
        )
        self.browse_btn.pack(side="left")
        
        # دکمه اتصال
        self.connect_btn = ctk.CTkButton(
            conn_frame,
            text="🔌 اتصال به سرور",
            height=45,
            font=("Arial", 14, "bold"),
            command=self.connect_to_server,
            corner_radius=10
        )
        self.connect_btn.pack(pady=(10, 15), padx=15, fill="x")
    
    def create_status_panel(self, parent):
        """پنل وضعیت - سمت چپ پایین"""
        
        status_frame = ctk.CTkFrame(parent, corner_radius=15)
        status_frame.pack(fill="x", padx=15, pady=10)
        
        ctk.CTkLabel(
            status_frame,
            text="📊 وضعیت سیستم شما در یک نگاه",
            font=("Arial", 16, "bold")
        ).pack(anchor="w", pady=(10, 5), padx=15)
        
        ctk.CTkLabel(
            status_frame,
            text="بررسی‌ها را اجرا کنید تا وضعیت امنیتی مشخص شود.",
            font=("Arial", 12),
            text_color="#9DB8AA"
        ).pack(anchor="w", pady=(0, 10), padx=15)
        
        # ===== دکمه اسکن =====
        self.scan_btn = ctk.CTkButton(
            status_frame,
            text="🚀 شروع بررسی امنیتی",
            height=55,
            font=("Arial", 18, "bold"),
            command=self.start_scan,
            state="disabled",
            corner_radius=10,
            fg_color="#19A866",
            hover_color="#1F9D63"
        )
        self.scan_btn.pack(pady=(5, 10), padx=15, fill="x")
        
        # وضعیت
        self.status_label = ctk.CTkLabel(
            status_frame,
            text="⚪ برای شروع بررسی، دکمه بالا را بزنید.",
            font=("Arial", 13),
            text_color="#9DB8AA"
        )
        self.status_label.pack(anchor="w", pady=(0, 5), padx=15)
        
        # ===== آمار =====
        stats_frame = ctk.CTkFrame(status_frame, corner_radius=10)
        stats_frame.pack(fill="x", padx=15, pady=(5, 10))
        
        # 4 ستون آمار
        self.stat_labels = {}
        stats_data = [
            ("🟢", "ایمن", "0", "pass"),
            ("🟡", "ریسک متوسط", "0", "medium"),
            ("🟠", "ریسک بالا", "0", "high"),
            ("🔴", "بحرانی", "0", "critical")
        ]
        
        stats_grid = ctk.CTkFrame(stats_frame, fg_color="transparent")
        stats_grid.pack(fill="x", padx=5, pady=5)
        
        for i, (icon, label, count, key) in enumerate(stats_data):
            stat_frame = ctk.CTkFrame(stats_grid, fg_color="transparent")
            stat_frame.grid(row=0, column=i, padx=5, sticky="nsew")
            stats_grid.grid_columnconfigure(i, weight=1)
            
            ctk.CTkLabel(stat_frame, text=icon, font=("Arial", 16)).pack()
            ctk.CTkLabel(stat_frame, text=label, font=("Arial", 10), text_color="#7F9B8B").pack()
            
            label_widget = ctk.CTkLabel(stat_frame, text=count, font=("Arial", 20, "bold"))
            label_widget.pack()
            self.stat_labels[key] = label_widget
        
        # اطلاعات اضافی
        info_frame = ctk.CTkFrame(stats_frame, fg_color="transparent")
        info_frame.pack(fill="x", padx=5, pady=(5, 0))
        
        info_grid = ctk.CTkFrame(info_frame, fg_color="transparent")
        info_grid.pack(fill="x")
        
        info_data = [
            ("نوع بررسی", "فقط خواندنی"),
            ("نسخه", "1.4"),
            ("بررسی‌ها", "0"),
            ("پورت‌ها", "0")
        ]
        
        for i, (label, value) in enumerate(info_data):
            info_item = ctk.CTkFrame(info_grid, fg_color="transparent")
            info_item.grid(row=0, column=i, padx=5, sticky="nsew")
            info_grid.grid_columnconfigure(i, weight=1)
            
            ctk.CTkLabel(info_item, text=label, font=("Arial", 9), text_color="#7F9B8B").pack()
            ctk.CTkLabel(info_item, text=value, font=("Arial", 12, "bold")).pack()
        
        # پیشرفت
        self.progress = ctk.CTkProgressBar(status_frame, height=10, corner_radius=5)
        self.progress.pack(pady=(10, 5), padx=15, fill="x")
        self.progress.set(0)
        
        self.progress_label = ctk.CTkLabel(
            status_frame,
            text="0%",
            font=("Arial", 11),
            text_color="#7F9B8B"
        )
        self.progress_label.pack(anchor="e", padx=15)
    
    def create_results_panel(self, parent):
        """پنل نتایج - سمت راست"""
        
        # ===== Score =====
        score_frame = ctk.CTkFrame(parent, corner_radius=15)
        score_frame.pack(fill="x", padx=15, pady=(15, 10))
        
        score_grid = ctk.CTkFrame(score_frame, fg_color="transparent")
        score_grid.pack(fill="x", padx=15, pady=10)
        
        # دایره امتیاز
        self.score_circle = ctk.CTkFrame(
            score_grid,
            width=100,
            height=100,
            corner_radius=50,
            fg_color="#08150F"
        )
        self.score_circle.pack(side="left", padx=(0, 20))
        self.score_circle.pack_propagate(False)
        
        ctk.CTkLabel(
            self.score_circle,
            text="--",
            font=("Arial", 36, "bold"),
            text_color="#39D98A"
        ).pack(expand=True)
        
        # اطلاعات امتیاز
        score_info = ctk.CTkFrame(score_grid, fg_color="transparent")
        score_info.pack(side="left", fill="both", expand=True)
        
        self.score_label = ctk.CTkLabel(
            score_info,
            text="امتیاز امنیت",
            font=("Arial", 20, "bold")
        )
        self.score_label.pack(anchor="w")
        
        self.score_sub = ctk.CTkLabel(
            score_info,
            text="آماده بررسی",
            font=("Arial", 14),
            text_color="#7F9B8B"
        )
        self.score_sub.pack(anchor="w")
        
        # ===== Log / Results =====
        log_frame = ctk.CTkFrame(parent, corner_radius=15)
        log_frame.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        
        # هدر لاگ
        log_header = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_header.pack(fill="x", padx=10, pady=(10, 5))
        
        ctk.CTkLabel(
            log_header,
            text="📋 خروجی اسکن",
            font=("Arial", 14, "bold")
        ).pack(side="left")
        
        self.log_count = ctk.CTkLabel(
            log_header,
            text="۰ آیتم",
            font=("Arial", 11),
            text_color="#7F9B8B"
        )
        self.log_count.pack(side="right")
        
        # Textbox برای نمایش لاگ
        self.result_text = ctk.CTkTextbox(
            log_frame,
            font=("Consolas", 11),
            corner_radius=10
        )
        self.result_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        # پیام پیش‌فرض
        self.result_text.insert("1.0", "🔍 برای شروع اسکن، دکمه 'شروع بررسی امنیتی' را بزنید.\n\n")
        self.result_text.insert("end", "═" * 60 + "\n")
        self.result_text.insert("end", "📌 مراحل اسکن:\n")
        self.result_text.insert("end", "  1️⃣ اتصال به سرور\n")
        self.result_text.insert("end", "  2️⃣ بررسی ۱۰۰ آیتم امنیتی\n")
        self.result_text.insert("end", "  3️⃣ تولید گزارش HTML\n")
        self.result_text.insert("end", "\n⏳ منتظر شروع...\n")
        
        # ===== Report Button =====
        report_btn_frame = ctk.CTkFrame(parent, fg_color="transparent")
        report_btn_frame.pack(fill="x", padx=15, pady=(0, 15))
        
        self.open_report_btn = ctk.CTkButton(
            report_btn_frame,
            text="📄 باز کردن آخرین گزارش",
            height=40,
            font=("Arial", 13, "bold"),
            command=self.open_report,
            state="disabled",
            corner_radius=10
        )
        self.open_report_btn.pack(fill="x")
    
    def browse_key_file(self):
        filename = filedialog.askopenfilename(
            title="انتخاب فایل کلید SSH",
            filetypes=[("SSH Key Files", "*.pem *.key *.ppk"), ("All Files", "*.*")]
        )
        if filename:
            self.key_entry.delete(0, "end")
            self.key_entry.insert(0, filename)
    
    def connect_to_server(self):
        if self.is_connected:
            self.disconnect_server()
            return
        
        host = self.host_entry.get().strip()
        port = self.port_entry.get().strip()
        username = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()
        key_path = self.key_entry.get().strip()
        
        if not host or not username:
            messagebox.showerror("خطا", "لطفاً آدرس سرور و نام کاربری را وارد کنید")
            return
        
        self.connect_btn.configure(state="disabled", text="⏳ در حال اتصال...")
        self.status_label.configure(text="⏳ در حال اتصال...", text_color="#F3C969")
        self.overall_status.configure(text="⏳ در حال اتصال...", text_color="#F3C969")
        
        threading.Thread(
            target=self._connect_thread,
            args=(host, port, username, password or None, key_path or None),
            daemon=True
        ).start()
    
    def _connect_thread(self, host, port, username, password, key_path):
        try:
            self.ssh_manager = SSHManager()
            self.ssh_manager.connect(host, port, username, password, key_path)
            self.after(0, self._connection_success)
        except Exception as e:
            self.after(0, self._connection_failed, str(e))
    
    def _connection_success(self):
        self.is_connected = True
        self.connect_btn.configure(
            state="normal",
            text="✅ متصل شد",
            fg_color="#2B5B3F"
        )
        self.scan_btn.configure(state="normal")
        self.status_label.configure(text="✅ اتصال با موفقیت برقرار شد", text_color="#39D98A")
        self.overall_status.configure(text="✅ متصل", text_color="#39D98A")
        
        self.result_text.insert("end", "\n✅ اتصال به سرور برقرار شد\n")
        self.result_text.insert("end", f"   📍 Host: {self.ssh_manager.hostname}\n")
        self.result_text.insert("end", f"   👤 User: {self.ssh_manager.username}\n")
        self.result_text.insert("end", "═" * 60 + "\n\n")
        self.result_text.see("end")
        
        messagebox.showinfo("موفقیت", "اتصال با موفقیت برقرار شد")
    
    def _connection_failed(self, error):
        self.connect_btn.configure(state="normal", text="🔌 اتصال به سرور", fg_color=None)
        self.status_label.configure(text=f"❌ خطا: {error[:50]}...", text_color="#FF4D5F")
        self.overall_status.configure(text="❌ خطا", text_color="#FF4D5F")
        
        self.result_text.insert("end", f"\n❌ خطا در اتصال: {error}\n")
        self.result_text.see("end")
        
        messagebox.showerror("خطا", f"اتصال ناموفق بود:\n\n{error}")
    
    def disconnect_server(self):
        if self.ssh_manager:
            self.ssh_manager.close()
            self.ssh_manager = None
        self.is_connected = False
        self.connect_btn.configure(state="normal", text="🔌 اتصال به سرور", fg_color=None)
        self.scan_btn.configure(state="disabled")
        self.status_label.configure(text="⚪ منتظر اتصال...", text_color="#7F9B8B")
        self.overall_status.configure(text="⚪ آماده", text_color="#7F9B8B")
        self.progress.set(0)
        self.progress_label.configure(text="0%")
    
    def start_scan(self):
        """شروع اسکن با نمایش لاگ زنده"""
        if not self.is_connected or not self.ssh_manager:
            messagebox.showerror("خطا", "ابتدا به سرور متصل شوید")
            return
        
        # غیرفعال کردن دکمه‌ها
        self.scan_btn.configure(state="disabled", text="⏳ در حال اسکن...")
        self.connect_btn.configure(state="disabled")
        self.overall_status.configure(text="⏳ در حال اسکن...", text_color="#F3C969")
        
        # پاک کردن لاگ قبلی
        self.result_text.delete("1.0", "end")
        self.result_text.insert("1.0", "🚀 شروع اسکن امنیتی...\n")
        self.result_text.insert("end", "═" * 60 + "\n\n")
        self.result_text.see("end")
        
        # ریست آمار
        for key in self.stat_labels:
            self.stat_labels[key].configure(text="0")
        self.score_label.configure(text="در حال اسکن...")
        self.score_sub.configure(text="⏳ لطفاً صبر کنید...")
        self.open_report_btn.configure(state="disabled")
        self.progress.set(0)
        self.progress_label.configure(text="0%")
        self.log_count.configure(text="در حال اجرا...")
        
        # شروع اسکن
        threading.Thread(target=self._scan_thread_with_logging, daemon=True).start()
    
    def _scan_thread_with_logging(self):
        """اسکن با نمایش لاگ زنده"""
        try:
            # Callbackها
            def log_callback(message):
                self.after(0, lambda: self._append_log(message))
            
            def progress_callback(value):
                self.after(0, lambda: self._update_progress(value))
            
            def status_callback(message):
                self.after(0, lambda: self._update_status(message))
            
            def result_callback(result):
                self.after(0, lambda: self._append_result(result))
            
            self.after(0, lambda: self._append_log("🔍 آماده‌سازی برای اسکن..."))
            self.after(0, lambda: self._append_log("📡 ارسال دستورات به سرور..."))
            
            # ایجاد موتور اسکن
            engine = ScannerEngine(
                self.ssh_manager,
                progress_callback=progress_callback,
                status_callback=status_callback,
                result_callback=result_callback
            )
            
            # اجرای اسکن
            start_time = datetime.now()
            results = engine.run_full_scan()
            elapsed = (datetime.now() - start_time).total_seconds()
            
            self.scan_results = results
            
            # محاسبه امتیاز
            self.scan_score = calculate_score(results)
            label_en, label_fa = get_score_label(self.scan_score)
            self.scan_label = label_fa
            
            # آمار
            status_counts, severity_counts = get_status_counts(results)
            
            # به‌روزرسانی UI
            self.after(0, self._scan_completed, results, status_counts, severity_counts, elapsed)
            
        except Exception as e:
            self.after(0, self._scan_failed, str(e))
    
    def _append_log(self, message):
        """افزودن لاگ با تایم‌استمپ"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.result_text.insert("end", f"[{timestamp}] {message}\n")
        self.result_text.see("end")
        self.root.update()
    
    def _append_result(self, result):
        """افزودن نتیجه یک چک"""
        if result.status == CheckStatus.PASS:
            icon = "✅"
            color = "#39D98A"
        elif result.status == CheckStatus.FAIL:
            icon = "❌"
            color = "#FF4D5F"
        elif result.status == CheckStatus.WARNING:
            icon = "⚠️"
            color = "#F3C969"
        else:
            icon = "ℹ️"
            color = "#7FB5FF"
        
        line = f"{icon} [{result.id}] {result.title}"
        self.result_text.insert("end", line + "\n")
        
        if result.status != CheckStatus.PASS:
            self.result_text.insert("end", f"   📝 {result.summary}\n")
        
        self.result_text.see("end")
        self.root.update()
    
    def _update_progress(self, value):
        """به‌روزرسانی پیشرفت"""
        self.progress.set(value / 100)
        self.progress_label.configure(text=f"{value}%")
        self.log_count.configure(text=f"{value}%")
        self.root.update()
    
    def _update_status(self, message):
        """به‌روزرسانی وضعیت"""
        self.status_label.configure(text=message, text_color="#7FB5FF")
        self.overall_status.configure(text=message[:30], text_color="#7FB5FF")
        self._append_log(f"📌 {message}")
        self.root.update()
    
    def _scan_completed(self, results, status_counts, severity_counts, elapsed):
        """پس از اتمام اسکن"""
        # امتیاز
        self.score_label.configure(text=f"امتیاز: {self.scan_score}/100")
        color = "#39D98A" if self.scan_score >= 60 else "#FF4D5F"
        self.score_label.configure(text_color=color)
        self.score_sub.configure(text=self.scan_label, text_color=color)
        
        # آمار
        self.stat_labels['critical'].configure(text=str(severity_counts.get(Severity.CRITICAL, 0)))
        self.stat_labels['high'].configure(text=str(severity_counts.get(Severity.HIGH, 0)))
        self.stat_labels['medium'].configure(text=str(severity_counts.get(Severity.MEDIUM, 0)))
        self.stat_labels['pass'].configure(text=str(status_counts.get(CheckStatus.PASS, 0)))
        
        # لاگ نهایی
        self._append_log("\n" + "═" * 60)
        self._append_log(f"✅ اسکن کامل شد! زمان: {elapsed:.1f} ثانیه")
        self._append_log(f"📊 امتیاز: {self.scan_score}/100 - {self.scan_label}")
        self._append_log(f"📋 {len(results)} آیتم بررسی شد")
        
        # فعال کردن دکمه‌ها
        self.scan_btn.configure(state="normal", text="🚀 شروع بررسی امنیتی")
        self.connect_btn.configure(state="normal")
        self.open_report_btn.configure(state="normal")
        self.overall_status.configure(text="✅ اسکن کامل شد", text_color="#39D98A")
        self.status_label.configure(text="✅ اسکن کامل شد", text_color="#39D98A")
        self.log_count.configure(text=f"{len(results)} آیتم")
        
        # تولید گزارش
        self.generate_reports(results)
    
    def _scan_failed(self, error):
        """خطا در اسکن"""
        self.scan_btn.configure(state="normal", text="🚀 شروع بررسی امنیتی")
        self.connect_btn.configure(state="normal")
        self.overall_status.configure(text="❌ خطا", text_color="#FF4D5F")
        self.status_label.configure(text=f"❌ خطا: {error[:50]}...", text_color="#FF4D5F")
        self._append_log(f"\n❌ خطا: {error}")
        messagebox.showerror("خطا", f"اسکن ناموفق بود:\n\n{error}")
    
    def generate_reports(self, results):
        """تولید گزارش"""
        try:
            self._append_log("📄 در حال تولید گزارش...")
            
            html_gen = HTMLReportGenerator(
                results=results,
                score=self.scan_score,
                label=self.scan_label,
                hostname=self.ssh_manager.hostname if self.ssh_manager else "Unknown",
                language=self.language
            )
            html_path = html_gen.generate(self.report_dir)
            
            json_gen = JSONReportGenerator(
                results=results,
                score=self.scan_score,
                label=self.scan_label,
                hostname=self.ssh_manager.hostname if self.ssh_manager else "Unknown"
            )
            json_path = json_gen.generate(self.report_dir)
            
            self.last_report_path = html_path
            self._append_log(f"✅ گزارش HTML: {os.path.basename(html_path)}")
            self._append_log(f"✅ گزارش JSON: {os.path.basename(json_path)}")
            self._append_log(f"📁 مسیر: {self.report_dir}")
            
            # باز کردن خودکار گزارش
            self.open_report()
            
        except Exception as e:
            self._append_log(f"⚠️ خطا در تولید گزارش: {e}")
    
    def open_report(self):
        """باز کردن گزارش"""
        if hasattr(self, 'last_report_path') and self.last_report_path and os.path.exists(self.last_report_path):
            os.startfile(self.last_report_path)
        else:
            # اگر گزارشی وجود ندارد، پوشه را باز کن
            os.startfile(self.report_dir)
    
    def on_closing(self):
        if self.ssh_manager:
            self.ssh_manager.close()
        self.destroy()


if __name__ == "__main__":
    app = MainWindow()
    app.mainloop()