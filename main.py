"""Application entry point and packaged smoke test."""
import sys
from pathlib import Path

def main():
    from ui.main_window import MainWindow
    app = MainWindow()
    if '--smoke-test' in sys.argv:
        from smoke_test import run_smoke_test
        app.after(200, lambda: run_smoke_test(app))
    app.mainloop()

if __name__ == '__main__':
    try:
        main()
    except Exception:
        import traceback
        root = Path(sys.executable).parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent
        (root / 'startup-error.log').write_text(traceback.format_exc(), encoding='utf-8')
        if '--smoke-test' not in sys.argv:
            from tkinter import messagebox
            messagebox.showerror('Ubuntu Security Scanner', 'Startup failed. See startup-error.log')
        sys.exit(1)
