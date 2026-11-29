# report/html_generator.py
import os
import json
from datetime import datetime
from typing import List
from jinja2 import Environment, FileSystemLoader, select_autoescape
from checks.base_check import CheckResult, CheckStatus, Severity
from utils.scoring import get_status_counts

class HTMLReportGenerator:
    """تولید گزارش HTML زیبا مشابه نمونه ویندوز"""
    
    def __init__(
        self,
        results: List[CheckResult],
        score: int,
        label: str,
        hostname: str,
        language: str = "fa"
    ):
        self.results = results
        self.score = score
        self.label = label
        self.hostname = hostname
        self.language = language
        self.timestamp = datetime.now()
        
        # مسیر قالب‌ها
        self.template_dir = os.path.join(os.path.dirname(__file__), 'templates')
        
    def generate(self, output_dir: str) -> str:
        """تولید فایل HTML"""
        # اطمینان از وجود پوشه
        os.makedirs(output_dir, exist_ok=True)
        
        # بارگذاری قالب
        env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=select_autoescape(['html', 'xml'])
        )
        template = env.get_template('report.html')
        
        # آماده‌سازی داده‌ها
        data = self.prepare_data()
        
        # رندر HTML
        html_content = template.render(**data)
        
        # ذخیره فایل
        filename = f"UbuntuSecurityReport_{self.timestamp.strftime('%Y%m%d_%H%M%S_%f')}.html"
        filepath = os.path.join(output_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filepath
    
    def prepare_data(self) -> dict:
        """آماده‌سازی داده‌ها برای قالب"""
        status_counts, severity_counts = get_status_counts(self.results)
        
        # دسته‌بندی نتایج
        findings_by_status = {
            'pass': [],
            'fail': [],
            'warning': [],
            'info': [],
            'na': []
        }
        
        for result in self.results:
            status_key = {
                CheckStatus.PASS: 'pass',
                CheckStatus.FAIL: 'fail',
                CheckStatus.WARNING: 'warning',
                CheckStatus.INFO: 'info',
                CheckStatus.NA: 'na'
            }[result.status]
            
            findings_by_status[status_key].append({
                'id': result.id,
                'category': result.category,
                'title': result.title,
                'status': result.status.value,
                'severity': result.severity.value,
                'summary': result.summary,
                'evidence': result.evidence,
                'recommendation': result.recommendation,
                'technical': result.technical,
                'weight': result.weight
            })
        
        # مرتب‌سازی موارد FAIL بر اساس شدت
        findings_by_status['fail'].sort(
            key=lambda x: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].index(x['severity'])
        )
        
        # ترجمه‌ها
        translations = {
            'fa': {
                'title': 'گزارش امنیت Ubuntu',
                'score': 'امتیاز امنیت',
                'critical': 'بحرانی',
                'high': 'ریسک بالا',
                'medium': 'ریسک متوسط',
                'pass': 'ایمن',
                'total_checks': 'تعداد بررسی‌ها',
                'host': 'سرور',
                'date': 'تاریخ',
                'finding': 'یافته',
                'evidence': 'شواهد',
                'recommendation': 'راهکار پیشنهادی',
                'technical': 'اطلاعات فنی',
                'status': 'وضعیت',
                'pass_status': 'ایمن',
                'fail_status': 'نیازمند اقدام',
                'warning_status': 'هشدار',
                'info_status': 'اطلاعاتی'
            },
            'en': {
                'title': 'Ubuntu Security Report',
                'score': 'Security Score',
                'critical': 'Critical',
                'high': 'High Risk',
                'medium': 'Medium Risk',
                'pass': 'Pass',
                'total_checks': 'Total Checks',
                'host': 'Host',
                'date': 'Date',
                'finding': 'Finding',
                'evidence': 'Evidence',
                'recommendation': 'Recommendation',
                'technical': 'Technical Details',
                'status': 'Status',
                'pass_status': 'Pass',
                'fail_status': 'Fail',
                'warning_status': 'Warning',
                'info_status': 'Info'
            }
        }
        
        lang_data = translations.get(self.language, translations['en'])
        
        return {
            'hostname': self.hostname,
            'score': self.score,
            'score_label': self.label,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'language': self.language,
            'translations': lang_data,
            'total_checks': len(self.results),
            'pass_count': status_counts[CheckStatus.PASS],
            'fail_count': status_counts[CheckStatus.FAIL],
            'warning_count': status_counts[CheckStatus.WARNING],
            'info_count': status_counts[CheckStatus.INFO],
            'critical_count': severity_counts[Severity.CRITICAL],
            'high_count': severity_counts[Severity.HIGH],
            'medium_count': severity_counts[Severity.MEDIUM],
            'low_count': severity_counts[Severity.LOW],
            'findings': findings_by_status,
            'has_findings': len(findings_by_status['fail']) > 0 or len(findings_by_status['warning']) > 0
        }