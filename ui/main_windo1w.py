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
    """پنجره اصلی برنامه با تم آبی"""
    
    def __init__(self):
        super().__init__()
        
        # ذخیره reference به خودش برای استفاده در threadها
        self.root = self
        
        # تنظیمات پنجره
        self.title("🛡 Ubuntu Security Scanner")
        self.geometry("1300x850")
        self.minsize(1100, 750)
        
        # تنظیم تم آبی
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # متغیرهای زبان
        self.language = "fa"
        
        # متغیرهای SSH
        self.ssh_manager = None
        self.is_connected = False
        self.scan_results = None
        self.scan_score = 0
        self.scan_label = ""
        self.last_report_path = None
        
        # مسیر گزارش‌ها
        base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath('.')
        self.report_dir = os.path.join(base_dir, 'UbuntuSecurityReports')
        os.makedirs(self.report_dir, exist_ok=True)
        
        # ساخت UI
        self.create_widgets()
        
        # مرکز کردن پنجره
        self.center_window()
        
        # در صورت بسته شدن
        self.protocol("WM_DELETE_WINDOW", self.on_closing)
    
    def center_window(self):
        """مرکز کردن پنجره"""
        self.update_idletasks()
        width = self.winfo_width()
        height = self.winfo_height()
        x = (self.winfo_screenwidth() // 2) - (width // 2)
        y = (self.winfo_screenheight() // 2) - (height // 2)
        self.geometry(f'{width}x{height}+{x}+{y}')
    
    def create_widgets(self):
        """ساخت ویجت‌های UI"""
        # فریم اصلی
        main_frame = ctk.CTkFrame(self, fg_color="transparent")
        main_frame.pack(fill="both", expand=True, padx=20, pady=20)
        
        # هدر
        self.create_header(main_frame)
        
        # محتوای اصلی
        content_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, pady=10)
        
        # پنل چپ (اتصال + وضعیت)
        left_panel = ctk.CTkFrame(content_frame, width=380, corner_radius=15)
        left_panel.pack(side="left", fill="both", expand=False, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        # پنل راست (نتایج)
        right_panel = ctk.CTkFrame(content_frame, corner_radius=15)
        right_panel.pack(side="right", fill="both", expand=True)
        
        self.create_connection_panel(left_panel)
        self.create_status_panel(left_panel)
        self.create_results_panel(right_panel)
    
    def create_header(self, parent):
        """ساخت هدر"""
        header_frame = ctk.CTkFrame(parent, fg_color="transparent", height=60)
        header_frame.pack(fill="x", pady=(0, 15))
        
        self.header_label = ctk.CTkLabel(
            header_frame,
            text="🛡 Ubuntu Security Scanner",
            font=("Arial", 28, "bold")
        )
        self.header_label.pack(side="left")
    
    def create_connection_panel(self, parent):
        """پنل اتصال SSH"""
        conn_frame = ctk.CTkFrame(parent, corner_radius=15)
        conn_frame.pack(fill="x", padx=15, pady=10)
        
        ctk.CTkLabel(
            conn_frame,
            text="🔗 اتصال به سرور",
            font=("Arial", 18, "bold")
        ).pack(pady=(15, 10))
        
        fields_frame = ctk.CTkFrame(conn_frame, fg_color="transparent")
        fields_frame.pack(fill="x", padx=15)
        
        # Host
        ctk.CTkLabel(fields_frame, text="آدرس سرور (IP):", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.host_entry = ctk.CTkEntry(fields_frame, placeholder_text="192.168.1.100", width=320, height=35)
        self.host_entry.pack(pady=(0, 8))
        
        # Port
        ctk.CTkLabel(fields_frame, text="پورت:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.port_entry = ctk.CTkEntry(fields_frame, placeholder_text="22", width=320, height=35)
        self.port_entry.insert(0, "22")
        self.port_entry.pack(pady=(0, 8))
        
        # Username
        ctk.CTkLabel(fields_frame, text="نام کاربری:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.user_entry = ctk.CTkEntry(fields_frame, placeholder_text="username", width=320, height=35)
        self.user_entry.pack(pady=(0, 8))
        
        # Password
        ctk.CTkLabel(fields_frame, text="رمز عبور:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        self.pass_entry = ctk.CTkEntry(fields_frame, placeholder_text="********", show="*", width=320, height=35)
        self.pass_entry.pack(pady=(0, 8))
        
        # SSH Key
        ctk.CTkLabel(fields_frame, text="فایل کلید SSH:", font=("Arial", 12)).pack(anchor="w", pady=(0, 2))
        key_frame = ctk.CTkFrame(fields_frame, fg_color="transparent")
        key_frame.pack(fill="x", pady=(0, 10))
        
        self.key_entry = ctk.CTkEntry(key_frame, placeholder_text="مسیر فایل کلید", width=250, height=35)
        self.key_entry.pack(side="left", padx=(0, 5))
        
        self.browse_btn = ctk.CTkButton(
            key_frame,
            text="📁 انتخاب",
            width=70,
            height=35,
            command=self.browse_key_file,
            font=("Arial", 12)
        )
        self.browse_btn.pack(side="left")
        
        # دکمه اتصال
        self.connect_btn = ctk.CTkButton(
            conn_frame,
            text="🔌 اتصال",
            height=45,
            font=("Arial", 14, "bold"),
            command=self.connect_to_server,
            corner_radius=10
        )
        self.connect_btn.pack(pady=(0, 15), padx=15, fill="x")
    
    def create_status_panel(self, parent):
        """پنل وضعیت"""
        status_frame = ctk.CTkFrame(parent, corner_radius=15)
        status_frame.pack(fill="x", padx=15, pady=10)
        
        ctk.CTkLabel(status_frame, text="📊 وضعیت:", font=("Arial", 14, "bold")).pack(anchor="w", pady=(10, 5))
        
        self.status_label = ctk.CTkLabel(
            status_frame,
            text="⚪ منتظر اتصال...",
            font=("Arial", 13),
            text_color="#7F9B8B"
        )
        self.status_label.pack(anchor="w", pady=(0, 10))
        
        ctk.CTkLabel(status_frame, text="پیشرفت:", font=("Arial", 14, "bold")).pack(anchor="w")
        
        self.progress = ctk.CTkProgressBar(status_frame, height=12, corner_radius=6, width=320)
        self.progress.pack(pady=(5, 5))
        self.progress.set(0)
        
        self.progress_label = ctk.CTkLabel(status_frame, text="0%", font=("Arial", 12))
        self.progress_label.pack(anchor="e")
        
        self.scan_btn = ctk.CTkButton(
            status_frame,
            text="🚀 شروع اسکن",
            height=45,
            font=("Arial", 14, "bold"),
            command=self.start_scan,
            state="disabled",
            corner_radius=10
        )
        self.scan_btn.pack(pady=(10, 10), fill="x")
    
    def create_results_panel(self, parent):
        """پنل نتایج"""
        results_frame = ctk.CTkFrame(parent, corner_radius=15)
        results_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        ctk.CTkLabel(
            results_frame,
            text="📊 امتیاز امنیت",
            font=("Arial", 18, "bold")
        ).pack(anchor="w", pady=(15, 10), padx=15)
        
        # نمایش امتیاز
        score_frame = ctk.CTkFrame(results_frame, corner_radius=15, height=120)
        score_frame.pack(fill="x", padx=15, pady=(0, 15))
        
        self.score_label = ctk.CTkLabel(
            score_frame,
            text="--",
            font=("Arial", 56, "bold"),
            text_color="#39D98A"
        )
        self.score_label.pack(side="left", padx=20, pady=10)
        
        self.score_text = ctk.CTkLabel(
            score_frame,
            text="",
            font=("Arial", 16),
            text_color="#9FB9AA"
        )
        self.score_text.pack(side="left", pady=20)
        
        # آمار
        stats_frame = ctk.CTkFrame(results_frame, corner_radius=15)
        stats_frame.pack(fill="x", padx=15, pady=(0, 10))
        
        stats_grid = ctk.CTkFrame(stats_frame, fg_color="transparent")
        stats_grid.pack(fill="x", padx=10, pady=10)
        
        stats = [
            ("🔴", "بحرانی", "0", "critical"),
            ("🟠", "ریسک بالا", "0", "high"),
            ("🟡", "ریسک متوسط", "0", "medium"),
            ("🟢", "ایمن", "0", "pass")
        ]
        
        self.stat_labels = {}
        
        for i, (icon, label, count, key) in enumerate(stats):
            stat_frame = ctk.CTkFrame(stats_grid, fg_color="transparent")
            stat_frame.grid(row=0, column=i, padx=10, sticky="nsew")
            
            ctk.CTkLabel(stat_frame, text=icon + " " + label, font=("Arial", 12)).pack()
            
            label_widget = ctk.CTkLabel(stat_frame, text=count, font=("Arial", 24, "bold"))
            label_widget.pack()
            
            self.stat_labels[key] = label_widget
        
        # لیست نتایج (Scrollable)
        result_list_frame = ctk.CTkFrame(results_frame, corner_radius=15)
        result_list_frame.pack(fill="both", expand=True, padx=15, pady=10)
        
        self.result_text = ctk.CTkTextbox(result_list_frame, font=("Consolas", 11), height=200)
        self.result_text.pack(fill="both", expand=True, padx=10, pady=10)
        
        # دکمه باز کردن گزارش
        self.open_report_btn = ctk.CTkButton(
            results_frame,
            text="📄 باز کردن گزارش",
            height=40,
            font=("Arial", 13, "bold"),
            command=self.open_report,
            state="disabled",
            corner_radius=10
        )
        self.open_report_btn.pack(pady=(0, 15), padx=15, fill="x")
    
    def browse_key_file(self):
        """انتخاب فایل کلید SSH"""
        filename = filedialog.askopenfilename(
            title="انتخاب فایل کلید SSH",
            filetypes=[("SSH Key Files", "*.pem *.key *.ppk"), ("All Files", "*.*")]
        )
        if filename:
            self.key_entry.delete(0, "end")
            self.key_entry.insert(0, filename)
    
    def connect_to_server(self):
        """اتصال به سرور از طریق SSH"""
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
        
        threading.Thread(
            target=self._connect_thread,
            args=(host, port, username, password or None, key_path or None),
            daemon=True
        ).start()
    
    def _connect_thread(self, host, port, username, password, key_path):
        """اتصال در ترد جداگانه"""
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
        messagebox.showinfo("موفقیت", "اتصال با موفقیت برقرار شد")
    
    def _connection_failed(self, error):
        self.connect_btn.configure(state="normal", text="🔌 اتصال", fg_color=None)
        self.status_label.configure(text=f"❌ خطا: {error[:50]}", text_color="#FF4D5F")
        messagebox.showerror("خطا", f"اتصال ناموفق بود:\n\n{error}")
    
    def disconnect_server(self):
        if self.ssh_manager:
            self.ssh_manager.close()
            self.ssh_manager = None
        self.is_connected = False
        self.connect_btn.configure(state="normal", text="🔌 اتصال", fg_color=None)
        self.scan_btn.configure(state="disabled")
        self.status_label.configure(text="⚪ منتظر اتصال...", text_color="#7F9B8B")
        self.progress.set(0)
        self.progress_label.configure(text="0%")
        self.result_text.delete("1.0", "end")
    
    def start_scan(self):
        """شروع اسکن با نمایش لاگ زنده"""
        if not self.is_connected or not self.ssh_manager:
            messagebox.showerror("خطا", "ابتدا به سرور متصل شوید")
            return
        
        self.scan_btn.configure(state="disabled", text="⏳ در حال اسکن...")
        self.connect_btn.configure(state="disabled")
        
        self.result_text.delete("1.0", "end")
        self.result_text.insert("1.0", "🚀 شروع اسکن امنیتی...\n")
        self.result_text.insert("end", "═" * 60 + "\n\n")
        self.result_text.see("end")
        self.root.update()
        
        for key in self.stat_labels:
            self.stat_labels[key].configure(text="0")
        self.score_label.configure(text="--", text_color="#39D98A")
        self.score_text.configure(text="")
        self.open_report_btn.configure(state="disabled")
        
        threading.Thread(target=self._scan_thread_with_logging, daemon=True).start()
    
    def _scan_thread_with_logging(self):
        """اسکن با نمایش لاگ زنده"""
        try:
            def log_callback(message):
                self.after(0, lambda: self._append_log(message))
            
            def progress_callback(value):
                self.after(0, lambda: self._update_progress(value))
            
            def status_callback(message):
                self.after(0, lambda: self._update_status(message))
            
            def result_callback(result):
                self.after(0, lambda: self._append_result(result))
            
            self.after(0, lambda: self._append_log("🔍 آماده‌سازی برای اسکن..."))
            
            engine = ScannerEngine(
                self.ssh_manager,
                progress_callback=progress_callback,
                status_callback=status_callback,
                result_callback=result_callback
            )
            
            results = engine.run_full_scan()
            self.scan_results = results
            
            self.scan_score = calculate_score(results)
            label_en, label_fa = get_score_label(self.scan_score)
            self.scan_label = label_fa if self.language == "fa" else label_en
            
            status_counts, severity_counts = get_status_counts(results)
            self.after(0, self._scan_completed, results, status_counts, severity_counts)
            
        except Exception as e:
            self.after(0, self._scan_failed, str(e))
    
    def _append_log(self, message):
        from datetime import datetime
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.result_text.insert("end", f"[{timestamp}] {message}\n")
        self.result_text.see("end")
        self.root.update()
    
    def _append_result(self, result):
        icon = "✅" if result.status == CheckStatus.PASS else "❌" if result.status == CheckStatus.FAIL else "⚠️" if result.status == CheckStatus.WARNING else "ℹ️"
        line = f"{icon} [{result.id}] {result.title}"
        self.result_text.insert("end", line + "\n")
        if result.status != CheckStatus.PASS:
            self.result_text.insert("end", f"   📝 {result.summary}\n")
        self.result_text.see("end")
        self.root.update()
    
    def _update_progress(self, value):
        self.progress.set(value / 100)
        self.progress_label.configure(text=f"{value}%")
        self.root.update()
    
    def _update_status(self, message):
        self.status_label.configure(text=message, text_color="#7FB5FF")
        self._append_log(f"📌 {message}")
        self.root.update()
    
    def _scan_completed(self, results, status_counts, severity_counts):
        self.score_label.configure(text=str(self.scan_score), 
                                   text_color="#39D98A" if self.scan_score >= 60 else "#FF4D5F")
        
        self.stat_labels['critical'].configure(text=str(severity_counts.get(Severity.CRITICAL, 0)))
        self.stat_labels['high'].configure(text=str(severity_counts.get(Severity.HIGH, 0)))
        self.stat_labels['medium'].configure(text=str(severity_counts.get(Severity.MEDIUM, 0)))
        self.stat_labels['pass'].configure(text=str(status_counts.get(CheckStatus.PASS, 0)))
        
        self.scan_btn.configure(state="normal", text="🚀 شروع اسکن")
        self.connect_btn.configure(state="normal")
        self.open_report_btn.configure(state="normal")
        self.status_label.configure(text="✅ اسکن کامل شد", text_color="#39D98A")
        
        self._append_log("\n" + "═" * 60)
        self._append_log(f"✅ اسکن کامل شد! امتیاز: {self.scan_score}/100")
        
        # تولید گزارش
        self.generate_reports(results)
    
    def _scan_failed(self, error):
        self.scan_btn.configure(state="normal", text="🚀 شروع اسکن")
        self.connect_btn.configure(state="normal")
        self.status_label.configure(text=f"❌ خطا: {error[:50]}", text_color="#FF4D5F")
        self._append_log(f"\n❌ خطا: {error}")
        messagebox.showerror("خطا", f"اسکن ناموفق بود:\n\n{error}")
    
    def generate_reports(self, results):
        try:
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
            json_gen.generate(self.report_dir)
            
            self.last_report_path = html_path
            self._append_log(f"📄 گزارش در {html_path} ذخیره شد")
            
        except Exception as e:
            self._append_log(f"⚠️ خطا در تولید گزارش: {e}")
    
    def open_report(self):
        if hasattr(self, 'last_report_path') and self.last_report_path and os.path.exists(self.last_report_path):
            os.startfile(self.last_report_path)
        else:
            messagebox.showwarning("خطا", "گزارشی برای نمایش وجود ندارد")
    
    def on_closing(self):
        if self.ssh_manager:
            self.ssh_manager.close()
        self.destroy()


# برای تست مستقیم
if __name__ == "__main__":
    app = MainWindow()
    app.mainloop()