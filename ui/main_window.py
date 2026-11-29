# ui/main_window.py
import customtkinter as ctk
from tkinter import messagebox, filedialog, TclError
import threading
import os
import sys
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ssh_manager import SSHManager
from scanner_engine import ScannerEngine
from report.html_generator import HTMLReportGenerator
from report.json_generator import JSONReportGenerator
from utils.scoring import calculate_score, get_score_label, get_status_counts
from checks.base_check import CheckStatus, Severity


class MainWindow(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("🛡 Ubuntu Security Scanner")
        self.geometry("1380x900")
        self.minsize(1050, 700)
        
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        self.ssh_manager = None
        self.is_connected = False
        self.scan_results = None
        self.scan_score = 0
        self.scan_label = ""
        self.last_report_path = None
        self.language = "fa"
        
        base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath('.')
        self.report_dir = os.path.join(base_dir, 'UbuntuSecurityReports')
        os.makedirs(self.report_dir, exist_ok=True)
        
        self.load_app_fonts()
        self.create_widgets()
        self.setup_themes()
        self.setup_language()
        self.center_window()
        self.protocol("WM_DELETE_WINDOW", self.on_closing)
    
    def setup_language(self):
        self.ui_translations = {
            "بررسی امنیت سرورهای Ubuntu / Debian": "Ubuntu / Debian server security assessment",
            "آماده": "Ready", "اتصال به سرور": "Connect to server", "آدرس سرور (IP)": "Server address (IP)",
            "پورت SSH": "SSH port", "نام کاربری": "Username", "رمز عبور": "Password",
            "فایل کلید SSH (اختیاری)": "SSH key file (optional)", "مسیر فایل کلید": "SSH key path",
            "وضعیت سیستم": "System status", "منتظر اتصال به سرور": "Waiting for server connection",
            "ایمن": "Safe", "متوسط": "Medium", "بالا": "High", "بحرانی": "Critical",
            "نوع بررسی": "Scan type", "فقط خواندنی": "Read only", "نسخه": "Version",
            "بررسی‌ها": "Checks", "پورت‌ها": "Ports", "شروع بررسی امنیتی": "Start security scan",
            "امتیاز امنیت": "Security score", "آماده بررسی": "Ready to scan", "خروجی اسکن": "Scan output",
            "باز کردن آخرین گزارش": "Open latest report", "۰ آیتم": "0 items",
            "برای شروع، به سرور متصل شوید و بررسی امنیتی را اجرا کنید.\n\n۱. اتصال امن به سرور\n۲. اجرای بررسی‌های امنیتی\n۳. تولید گزارش HTML و JSON\n\nمنتظر اتصال…\n":
                "To begin, connect to a server and run a security scan.\n\n1. Connect securely\n2. Run security checks\n3. Generate HTML and JSON reports\n\nWaiting for connection…\n",
        }
        self.language_widgets = []
        def collect(widget):
            for prop in ("text", "placeholder_text"):
                try:
                    value = widget.cget(prop)
                    if value in self.ui_translations:
                        self.language_widgets.append((widget, prop, value))
                except (AttributeError, ValueError, TypeError, TclError):
                    pass
            for child in widget.winfo_children():
                collect(child)
        collect(self)
        self.initial_result_text = self.result_text.get("1.0", "end-1c")
        self.language_choice = ctk.CTkOptionMenu(self.theme_bar, values=["فارسی", "English"], width=95, font=self.ui_font(13), dropdown_font=self.ui_font(13),
                                                 command=self.change_language)
        self.language_choice.pack(side="right", padx=(0, 8))
        self.language_choice.set("فارسی")
        self.style_theme_controls()

    def change_language(self, language):
        self.language = "en" if language == "English" else "fa"
        for widget, prop, original in self.language_widgets:
            if widget.winfo_exists() and widget.cget(prop) in (original, self.ui_translations[original]):
                widget.configure(**{prop: self.ui_translations[original] if self.language == "en" else original})
        current = self.result_text.get("1.0", "end-1c")
        original = self.initial_result_text
        translated = self.ui_translations.get(original, original)
        if current in (original, translated):
            self.result_text.delete("1.0", "end")
            self.result_text.insert("1.0", translated if self.language == "en" else original)

    def load_app_fonts(self):
        # Register bundled fonts only for this process; do not install system-wide.
        if sys.platform != "win32":
            return
        import ctypes
        from pathlib import Path
        resource_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
        for filename in ("Pinar-FD-Regular.ttf", "Pinar-FD-Bold.ttf"):
            font_path = resource_root / "assets" / "fonts" / filename
            if font_path.is_file():
                ctypes.windll.gdi32.AddFontResourceExW(str(font_path), 0x10, None)

    def setup_themes(self):
        # Each colour has a matched light and dark set of opaque, glass-like panels.
        self.themes = {
            "اقیانوس": (("#EAF7FF", "#FFFFFF", "#F5FAFF", "#D9EFFF", "#CBDDEA", "#24374D", "#59738C", "#146DD1"),
                       ("#090E1A", "#111827", "#0E1525", "#1A2338", "#29364F", "#F1F5F9", "#94A3B8", "#4389FF")),
            "آمتیست": (("#F3EEFF", "#FFFCFF", "#F9F6FF", "#E9DFFF", "#DCCFEE", "#392E50", "#75658C", "#7842D1"),
                    ("#120F1E", "#1D182B", "#171322", "#282039", "#443556", "#F4EDFF", "#B5A8C9", "#C29CFF")),
            "زمرد": (("#E9FCF5", "#FAFFFD", "#F2FCF8", "#D6F6E9", "#BFE2D5", "#203E37", "#587D70", "#007F62"),
                    ("#0A1715", "#102420", "#0D1D1A", "#18322B", "#2D5146", "#E8FAF2", "#9FC4B5", "#54DBAD")),
            "کهربا": (("#FFF4E9", "#FFFCFA", "#FFF8F4", "#FFE6D2", "#EFD2C5", "#50362F", "#8E6A60", "#BB5722"),
                   ("#1B100F", "#2A1B19", "#211513", "#38231F", "#5B3932", "#FFF0EA", "#C9A69B", "#FFA277")),
            "یاقوت": (("#FFF0F4", "#FFFCFD", "#FFF7FA", "#FFDFE8", "#EECAD8", "#50303E", "#8D6474", "#BE2D60"),
                  ("#1B0E16", "#2B1822", "#21121A", "#3A202E", "#60384B", "#FFEDF5", "#C9A0B2", "#FF89AE")),
        }
        self.selected_theme = "اقیانوس"
        self.is_dark = True
        self.theme_choice = ctk.CTkOptionMenu(self.theme_bar, values=list(self.themes), width=110, font=self.ui_font(13), dropdown_font=self.ui_font(13),
                                              command=self.apply_theme)
        self.theme_choice.pack(side="right", padx=(0, 12))
        self.theme_choice.set(self.selected_theme)
        self.night_button = ctk.CTkButton(self.theme_bar, text="☀", width=40, command=self.toggle_appearance)
        self.night_button.pack(side="right", padx=(0, 8))
        self.theme_originals = []
        def collect(widget):
            props = {}
            for prop in ("fg_color", "border_color", "text_color", "hover_color", "progress_color", "scrollbar_button_color"):
                try:
                    value = widget.cget(prop)
                    if isinstance(value, str) and value.startswith("#"):
                        props[prop] = value
                except (AttributeError, ValueError, TypeError, TclError):
                    pass
            if props:
                self.theme_originals.append((widget, props))
            for child in widget.winfo_children():
                collect(child)
        collect(self)
        self.apply_theme(self.selected_theme)

    def toggle_appearance(self):
        self.is_dark = not self.is_dark
        self.apply_theme(self.selected_theme)

    def apply_theme(self, name):
        self.selected_theme = name
        bg, card, field, panel, border, text, muted, accent = self.themes[name][int(self.is_dark)]
        ctk.set_appearance_mode("dark" if self.is_dark else "light")
        self.night_button.configure(text="☀" if self.is_dark else "☾")
        colors = {
            "#090E1A": bg, "#111827": card, "#0E1525": field,
            "#1A2338": panel, "#1B263C": panel, "#29364F": border,
            "#F1F5F9": text, "#E2E8F0": text, "#CBD5E1": text,
            "#94A3B8": muted, "#A8BBD8": muted,
            "#05C8E8": accent, "#4389FF": accent, "#387FF0": accent,
            "#2563EB": accent, "#1D4ED8": accent, "#2446B5": accent,
            "#3159D0": accent, "#22D3EE": accent,
            "#FBBF24": "#FBBF24" if self.is_dark else "#A66A00",
            "#FB923C": "#FB923C" if self.is_dark else "#BA5B18",
            "#FB7185": "#FB7185" if self.is_dark else "#BD3652",
        }
        for widget, props in self.theme_originals:
            if not widget.winfo_exists():
                continue
            try:
                widget.configure(**{key: colors.get(value.upper(), value) for key, value in props.items()})
            except (ValueError, TypeError, TclError):
                pass
        self.style_theme_controls()

    def style_theme_controls(self):
        # Deep, muted tones keep white text legible in both appearances.
        controls = {
            "اقیانوس": ("#166BB3", "#0E4E88", "#E9F4FF"),
            "آمتیست": ("#7544B8", "#542D91", "#F7F0FF"),
            "زمرد": ("#147C61", "#0D5D49", "#EFFFF8"),
            "کهربا": ("#B65223", "#8E3C18", "#FFF5ED"),
            "یاقوت": ("#B62D60", "#8F1E49", "#FFF1F7"),
        }
        base, hover, menu_text = controls[self.selected_theme]
        for name in ("theme_choice", "language_choice"):
            widget = getattr(self, name, None)
            if widget is not None:
                widget.configure(fg_color=base, button_color=hover, button_hover_color=hover,
                                 text_color="#FFFFFF", dropdown_fg_color=base,
                                 dropdown_hover_color=hover, dropdown_text_color=menu_text,
                                 corner_radius=10)
        self.night_button.configure(fg_color=base, hover_color=hover, text_color="#FFFFFF", corner_radius=10)
        self.overall_status.configure(fg_color=base, text_color="#FFFFFF")
        for widget in (self.connect_btn, self.scan_btn, self.open_report_btn):
            widget.configure(fg_color=base, hover_color=hover, text_color="#FFFFFF",
                             text_color_disabled="#E0DDEA")
        self.browse_btn.configure(fg_color=base, hover_color=hover, text_color="#FFFFFF")

    def center_window(self):
        self.update_idletasks()
        w = self.winfo_width()
        h = self.winfo_height()
        x = (self.winfo_screenwidth() // 2) - (w // 2)
        y = (self.winfo_screenheight() // 2) - (h // 2)
        self.geometry(f'{w}x{h}+{x}+{y}')
    
    def ui_font(self, size=14, bold=False):
        return (self.bold_font_family if bold else self.font_family, size, "bold" if bold else "normal")

    def card(self, parent, **kwargs):
        return ctk.CTkFrame(parent, fg_color="#111827", border_color="#29364F",
                            border_width=1, corner_radius=16, **kwargs)

    def create_widgets(self):
        from tkinter import font as tkfont
        available = set(tkfont.families(self))
        self.font_family = next((f for f in ("Pinar-FD Regular", "Pinar", "Pinar Regular", "PinarRegular", "Vazirmatn", "Vazir", "Segoe UI", "Tahoma")
                                 if f in available), "Arial")
        self.bold_font_family = "Pinar-FD Bold" if "Pinar-FD Bold" in available else self.font_family
        self.configure(fg_color="#090E1A")
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=22, pady=22)
        header = self.card(main, height=92)
        header.pack(fill="x", pady=(0, 22))
        header.pack_propagate(False)
        ctk.CTkLabel(header, text="◈", text_color="#05C8E8", font=("Segoe UI", 44)).pack(side="left", padx=(24, 16))
        titles = ctk.CTkFrame(header, fg_color="transparent")
        titles.pack(side="left", pady=12)
        ctk.CTkLabel(titles, text="v1.0  ·  Ubuntu Security Scanner", font=("Segoe UI", 27, "bold"), text_color="#F1F5F9").pack(anchor="w")
        ctk.CTkLabel(titles, text="بررسی امنیت سرورهای Ubuntu / Debian", font=self.ui_font(13), text_color="#94A3B8").pack(anchor="e")
        self.theme_bar = ctk.CTkFrame(header, fg_color="transparent")
        self.theme_bar.pack(side="right", padx=(0, 8))
        self.overall_status = ctk.CTkLabel(header, text="آماده", width=150, height=36, corner_radius=18,
                                         fg_color="#1B263C", text_color="#94A3B8", font=self.ui_font(13, True))
        self.overall_status.pack(side="right", padx=20)
        body = ctk.CTkFrame(main, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)
        left = ctk.CTkScrollableFrame(body, width=320, fg_color="#111827", corner_radius=16,
                                    border_width=1, border_color="#29364F", scrollbar_button_color="#29364F")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 16))
        right = self.card(body)
        right.grid(row=0, column=1, sticky="nsew")
        self.create_connection_panel(left)
        self.create_status_panel(left)
        self.create_results_panel(right)

    def create_connection_panel(self, parent):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.pack(fill="x", padx=12, pady=12)
        ctk.CTkLabel(frame, text="اتصال به سرور", font=self.ui_font(21, True), text_color="#F1F5F9").pack(anchor="e", pady=(0, 18))
        fields = [("host_entry", "آدرس سرور (IP)", "192.0.2.10", ""),
                  ("port_entry", "پورت SSH", "22", "22"),
                  ("user_entry", "نام کاربری", "username", ""),
                  ("pass_entry", "رمز عبور", "Password", "")]
        for name, title, hint, value in fields:
            ctk.CTkLabel(frame, text=title, font=self.ui_font(13), text_color="#94A3B8").pack(anchor="e", pady=(6, 4))
            entry = ctk.CTkEntry(frame, height=42, corner_radius=10, fg_color="#0E1525",
                                border_color="#29364F", border_width=1, text_color="#E2E8F0",
                                font=("Segoe UI", 14), placeholder_text=hint,
                                **({"show": "•"} if name == "pass_entry" else {}))
            entry.pack(fill="x", pady=(0, 7))
            if value:
                entry.insert(0, value)
            setattr(self, name, entry)
        ctk.CTkLabel(frame, text="فایل کلید SSH (اختیاری)", font=self.ui_font(13), text_color="#94A3B8").pack(anchor="e", pady=(8, 4))
        key = ctk.CTkFrame(frame, fg_color="transparent")
        key.pack(fill="x")
        self.browse_btn = ctk.CTkButton(key, text="…", width=44, height=42, font=self.ui_font(20),
                                      fg_color="#1B263C", hover_color="#29364F", command=self.browse_key_file)
        self.browse_btn.pack(side="left", padx=(0, 6))
        self.key_entry = ctk.CTkEntry(key, height=42, placeholder_text="مسیر فایل کلید", font=self.ui_font(13),
                                    fg_color="#0E1525", border_color="#29364F", border_width=1)
        self.key_entry.pack(side="left", fill="x", expand=True)
        self.connect_btn = ctk.CTkButton(frame, text="اتصال به سرور", height=48, corner_radius=11,
                                       font=self.ui_font(16, True), fg_color="#387FF0", hover_color="#2563EB",
                                       command=self.connect_to_server)
        self.connect_btn.pack(fill="x", pady=(22, 4))

    def create_status_panel(self, parent):
        frame = self.card(parent)
        frame.pack(fill="x", padx=12, pady=(4, 14))
        ctk.CTkLabel(frame, text="وضعیت سیستم", font=self.ui_font(16, True)).pack(anchor="e", padx=12, pady=(12, 4))
        self.status_label = ctk.CTkLabel(frame, text="منتظر اتصال به سرور", font=self.ui_font(12),
                                       text_color="#94A3B8", wraplength=270, justify="right")
        self.status_label.pack(fill="x", padx=10, pady=4)
        stats = ctk.CTkFrame(frame, fg_color="#0E1525", corner_radius=10)
        stats.pack(fill="x", padx=10, pady=8)
        self.stat_labels = {}
        for i, (key, title, color) in enumerate((("pass", "ایمن", "#22D3EE"), ("medium", "متوسط", "#FBBF24"),
                                                ("high", "بالا", "#FB923C"), ("critical", "بحرانی", "#FB7185"))):
            stats.grid_columnconfigure(i, weight=1)
            label = ctk.CTkLabel(stats, text="0", font=self.ui_font(21, True), text_color=color)
            label.grid(row=0, column=i, padx=6, pady=(8, 0))
            self.stat_labels[key] = label
            ctk.CTkLabel(stats, text=title, font=self.ui_font(11), text_color="#94A3B8").grid(row=1, column=i, pady=(0, 6))
        self.info_labels = {}
        info = ctk.CTkFrame(frame, fg_color="transparent")
        info.pack(fill="x", padx=10)
        for i, (title, value) in enumerate((("نوع بررسی", "فقط خواندنی"), ("نسخه", "1.0"), ("بررسی‌ها", "0"), ("پورت‌ها", "0"))):
            info.grid_columnconfigure(i, weight=1)
            ctk.CTkLabel(info, text=title, font=self.ui_font(10), text_color="#94A3B8").grid(row=0, column=i)
            label = ctk.CTkLabel(info, text=value, font=self.ui_font(11))
            label.grid(row=1, column=i)
            self.info_labels[title] = label
        self.progress = ctk.CTkProgressBar(frame, height=6, fg_color="#29364F", progress_color="#22D3EE")
        self.progress.pack(fill="x", padx=12, pady=(12, 3))
        self.progress.set(0)
        self.progress_label = ctk.CTkLabel(frame, text="0%", font=self.ui_font(11), text_color="#94A3B8")
        self.progress_label.pack(anchor="e", padx=12, pady=(0, 6))

    def create_results_panel(self, parent):
        self.scan_btn = ctk.CTkButton(parent, text="شروع بررسی امنیتی", height=68, font=self.ui_font(21, True),
                                     corner_radius=12, fg_color="#2563EB", hover_color="#1D4ED8",
                                     text_color_disabled="#A8BBD8", state="disabled", command=self.start_scan)
        self.scan_btn.pack(fill="x", padx=18, pady=(22, 22))
        score = ctk.CTkFrame(parent, fg_color="#1A2338", corner_radius=14, border_width=1, border_color="#29364F")
        score.pack(fill="x", padx=18, pady=(0, 14))
        self.score_circle = ctk.CTkFrame(score, width=120, height=120, corner_radius=60,
                                       fg_color="#0E1525", border_width=3, border_color="#4389FF")
        self.score_circle.pack(side="right", padx=20, pady=16)
        self.score_circle.pack_propagate(False)
        self.score_number = ctk.CTkLabel(self.score_circle, text="--", font=("Segoe UI", 36, "bold"), text_color="#05C8E8")
        self.score_number.pack(expand=True)
        info = ctk.CTkFrame(score, fg_color="transparent")
        info.pack(side="right", fill="both", expand=True, padx=10, pady=30)
        self.score_label = ctk.CTkLabel(info, text="امتیاز امنیت", font=self.ui_font(23, True))
        self.score_label.pack(anchor="e")
        self.score_sub = ctk.CTkLabel(info, text="آماده بررسی", font=self.ui_font(14), text_color="#94A3B8")
        self.score_sub.pack(anchor="e", pady=5)
        self.open_report_btn = ctk.CTkButton(parent, text="باز کردن آخرین گزارش", height=44,
                                           font=self.ui_font(14, True), fg_color="#2446B5", hover_color="#3159D0",
                                           text_color_disabled="#A8BBD8", state="disabled", command=self.open_report)
        self.open_report_btn.pack(side="bottom", fill="x", padx=18, pady=(0, 18))
        log = ctk.CTkFrame(parent, fg_color="#1A2338", corner_radius=14, border_width=1, border_color="#29364F")
        log.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        heading = ctk.CTkFrame(log, fg_color="transparent")
        heading.pack(fill="x", padx=14, pady=(10, 6))
        ctk.CTkLabel(heading, text="خروجی اسکن", font=self.ui_font(17, True)).pack(side="right")
        self.log_count = ctk.CTkLabel(heading, text="۰ آیتم", width=85, corner_radius=14,
                                    fg_color="#0E1525", font=self.ui_font(12), text_color="#94A3B8")
        self.log_count.pack(side="left")
        self.result_text = ctk.CTkTextbox(log, font=self.ui_font(14), corner_radius=10,
                                         fg_color="#0E1525", border_width=1, border_color="#29364F",
                                         text_color="#CBD5E1", spacing1=4, spacing3=4, wrap="word")
        self.result_text.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.result_text.insert("1.0", "برای شروع، به سرور متصل شوید و بررسی امنیتی را اجرا کنید.\n\n"
                                "۱. اتصال امن به سرور\n۲. اجرای بررسی‌های امنیتی\n۳. تولید گزارش HTML و JSON\n\nمنتظر اتصال…\n")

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
        self.overall_status.configure(text="⏳ در حال اتصال...", text_color="#FFFFFF")
        
        threading.Thread(target=self._connect_thread,
                         args=(host, port, username, password or None, key_path or None),
                         daemon=True).start()
    
    def _connect_thread(self, host, port, username, password, key_path):
        try:
            self.ssh_manager = SSHManager()
            self.ssh_manager.connect(host, port, username, password, key_path)
            self.after(0, self._connection_success)
        except Exception as e:
            self.after(0, self._connection_failed, str(e))
    
    def _connection_success(self):
        self.is_connected = True
        self.connect_btn.configure(state="normal", text="✅ متصل شد")
        
        # ============================================================
        # 🔴 دکمه اسکن رو فعال کن - اینجا توی پنل راست
        # ============================================================
        self.scan_btn.configure(state="normal")
        # ============================================================
        
        self.status_label.configure(text="✅ آماده اسکن", text_color="#22D3EE")
        self.overall_status.configure(text="✅ متصل", text_color="#FFFFFF")
        
        self.result_text.insert("end", "\n✅ اتصال به سرور برقرار شد\n")
        self.result_text.insert("end", f"   📍 Host: {self.ssh_manager.hostname}\n")
        self.result_text.insert("end", f"   👤 User: {self.ssh_manager.username}\n")
        self.result_text.insert("end", "═" * 60 + "\n\n")
        self.result_text.see("end")
        
        if hasattr(self, 'info_labels'):
            self.info_labels["بررسی‌ها"].configure(text="۱۰۰")
        
        messagebox.showinfo("موفقیت", "اتصال با موفقیت برقرار شد")
    
    def _connection_failed(self, error):
        self.connect_btn.configure(state="normal", text="🔌 اتصال به سرور")
        self.status_label.configure(text=f"❌ خطا: {error[:50]}...", text_color="#FF4D5F")
        self.overall_status.configure(text="❌ خطا", text_color="#FFFFFF")
        self.result_text.insert("end", f"\n❌ خطا در اتصال: {error}\n")
        self.result_text.see("end")
        messagebox.showerror("خطا", f"اتصال ناموفق بود:\n\n{error}")
    
    def disconnect_server(self):
        if self.ssh_manager:
            self.ssh_manager.close()
            self.ssh_manager = None
        self.is_connected = False
        self.connect_btn.configure(state="normal", text="🔌 اتصال به سرور")
        self.scan_btn.configure(state="disabled")
        self.status_label.configure(text="⚪ منتظر اتصال...", text_color="#94A3B8")
        self.overall_status.configure(text="⚪ آماده", text_color="#FFFFFF")
        self.progress.set(0)
        self.progress_label.configure(text="0%")
    
    def start_scan(self):
        if not self.is_connected or not self.ssh_manager:
            messagebox.showerror("خطا", "ابتدا به سرور متصل شوید")
            return
        
        self.scan_btn.configure(state="disabled", text="⏳ در حال اسکن...")
        self.connect_btn.configure(state="disabled")
        self.overall_status.configure(text="⏳ در حال اسکن...", text_color="#FFFFFF")
        
        self.result_text.delete("1.0", "end")
        self.result_text.insert("1.0", "🚀 شروع اسکن امنیتی...\n")
        self.result_text.insert("end", "═" * 60 + "\n\n")
        self.result_text.see("end")
        
        for key in self.stat_labels:
            self.stat_labels[key].configure(text="0")
        self.score_label.configure(text="در حال اسکن...")
        self.score_sub.configure(text="⏳ لطفاً صبر کنید...")
        self.score_number.configure(text="--")
        self.open_report_btn.configure(state="disabled")
        self.progress.set(0)
        self.progress_label.configure(text="0%")
        self.log_count.configure(text="در حال اجرا...")
        
        threading.Thread(target=self._scan_thread_with_logging, daemon=True).start()
    
    def _scan_thread_with_logging(self):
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
            
            start_time = datetime.now()
            results = engine.run_full_scan()
            elapsed = (datetime.now() - start_time).total_seconds()
            
            self.scan_results = results
            self.scan_score = calculate_score(results)
            label_en, label_fa = get_score_label(self.scan_score)
            self.scan_label = label_fa
            
            status_counts, severity_counts = get_status_counts(results)
            self.after(0, self._scan_completed, results, status_counts, severity_counts, elapsed)
            
        except Exception as e:
            self.after(0, self._scan_failed, str(e))
    
    def _append_log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.result_text.insert("end", f"[{timestamp}] {message}\n")
        self.result_text.see("end")
        self.update()
    
    def _append_result(self, result):
        if result.status == CheckStatus.PASS:
            icon = "✅"
        elif result.status == CheckStatus.FAIL:
            icon = "❌"
        elif result.status == CheckStatus.WARNING:
            icon = "⚠️"
        else:
            icon = "ℹ️"
        
        line = f"{icon} [{result.id}] {result.title}"
        self.result_text.insert("end", line + "\n")
        if result.status != CheckStatus.PASS:
            self.result_text.insert("end", f"   📝 {result.summary}\n")
        self.result_text.see("end")
        self.update()
    
    def _update_progress(self, value):
        self.progress.set(value / 100)
        self.progress_label.configure(text=f"{value}%")
        self.log_count.configure(text=f"{value}%")
        self.update()
    
    def _update_status(self, message):
        self.status_label.configure(text=message, text_color="#7FB5FF")
        self.overall_status.configure(text=message[:30], text_color="#FFFFFF")
        self._append_log(f"📌 {message}")
        self.update()
    
    def _scan_completed(self, results, status_counts, severity_counts, elapsed):
        self.score_number.configure(text=str(self.scan_score))
        color = "#22D3EE" if self.scan_score >= 60 else "#FF4D5F"
        self.score_number.configure(text_color=color)
        
        self.score_label.configure(text=f"امتیاز: {self.scan_score}/100", text_color=color)
        self.score_sub.configure(text=self.scan_label, text_color=color)
        
        self.stat_labels['critical'].configure(text=str(severity_counts.get(Severity.CRITICAL, 0)))
        self.stat_labels['high'].configure(text=str(severity_counts.get(Severity.HIGH, 0)))
        self.stat_labels['medium'].configure(text=str(severity_counts.get(Severity.MEDIUM, 0)))
        self.stat_labels['pass'].configure(text=str(status_counts.get(CheckStatus.PASS, 0)))
        
        self._append_log("\n" + "═" * 60)
        self._append_log(f"✅ اسکن کامل شد! زمان: {elapsed:.1f} ثانیه")
        self._append_log(f"📊 امتیاز: {self.scan_score}/100 - {self.scan_label}")
        self._append_log(f"📋 {len(results)} آیتم بررسی شد")
        
        self.scan_btn.configure(state="normal", text="🚀 شروع بررسی امنیتی")
        self.connect_btn.configure(state="normal")
        self.open_report_btn.configure(state="normal")
        self.overall_status.configure(text="✅ اسکن کامل شد", text_color="#FFFFFF")
        self.status_label.configure(text="✅ اسکن کامل شد", text_color="#22D3EE")
        self.log_count.configure(text=f"{len(results)} آیتم")
        
        self.generate_reports(results)
    
    def _scan_failed(self, error):
        self.scan_btn.configure(state="normal", text="🚀 شروع بررسی امنیتی")
        self.connect_btn.configure(state="normal")
        self.overall_status.configure(text="❌ خطا", text_color="#FFFFFF")
        self.status_label.configure(text=f"❌ خطا: {error[:50]}...", text_color="#FF4D5F")
        self._append_log(f"\n❌ خطا: {error}")
        messagebox.showerror("خطا", f"اسکن ناموفق بود:\n\n{error}")
    
    def generate_reports(self, results):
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
            
            self.open_report()
            
        except Exception as e:
            self._append_log(f"⚠️ خطا در تولید گزارش: {e}")
    
    def open_report(self):
        if hasattr(self, 'last_report_path') and self.last_report_path and os.path.exists(self.last_report_path):
            os.startfile(self.last_report_path)
        else:
            os.startfile(self.report_dir)
    
    def on_closing(self):
        if self.ssh_manager:
            self.ssh_manager.close()
        self.destroy()


if __name__ == "__main__":
    app = MainWindow()
    app.mainloop()