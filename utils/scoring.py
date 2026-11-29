# utils/scoring.py
from checks.base_check import CheckResult, CheckStatus, Severity
from typing import Tuple, Dict


def calculate_score(results: list) -> int:
    """
    scoring:
      - PASS  = 100% weight
      - WARNING = 50% weight (partial credit — belangrijk is beter dan slecht, maar niet optimaal)
      - FAIL / NA / INFO = 0% weight (از محاسبه ازključ, مگر اینکه NA/INFO باشد)
      - وزن總計 فقط چک‌هایی که weight > 0 و status NA/INFO نباشد dahil می‌شوند

    Return score clamped to [1, 100].
    """
    # 1. تنها چک‌هایی که weight > 0 دارند و status NA/INFO نباشند
    relevant = [r for r in results if r.weight > 0 and r.status not in (CheckStatus.NA, CheckStatus.INFO)]
    if not relevant:
        return 1

    # 2. مجموع وزن
    total_weight = sum(r.weight for r in relevant)

    # 3. امتیاز attained
    #    - PASS: تمام weight
    #    - WARNING: نیم weight
    #    - FAIL: صفر
    earned = sum(
        r.weight * (1.0 if r.status == CheckStatus.PASS else 0.5 if r.status == CheckStatus.WARNING else 0.0)
        for r in relevant
    )

    # 4. clamped to [1, 100]
    score = max(1, min(100, round(100 * earned / total_weight)))
    return score


def get_score_label(score: int) -> Tuple[str, str]:
    """
    دریافت برچسب امتیاز به دو زبان

    Args:
        score: امتیاز

    Returns:
        Tuple[str, str]: (برچسب انگلیسی, برچسب فارسی)
    """
    if score >= 90:
        return "EXCELLENT", "عالی"
    elif score >= 75:
        return "GOOD", "خوب"
    elif score >= 60:
        return "NEEDS ATTENTION", "نیازمند توجه"
    elif score >= 40:
        return "WEAK", "ضعیف"
    else:
        return "CRITICAL", "بحرانی"


def get_status_counts(results: list) -> Tuple[Dict, Dict]:
    """
    دریافت آمار وضعیت‌ها و شدت‌ها

    Args:
        results: لیست نتایج چک‌ها

    Returns:
        Tuple[Dict, Dict]: (آمار وضعیت‌ها, آمار شدت‌ها)
    """
    status_counts = {
        CheckStatus.PASS: 0,
        CheckStatus.FAIL: 0,
        CheckStatus.WARNING: 0,
        CheckStatus.INFO: 0,
        CheckStatus.NA: 0
    }

    severity_counts = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 0,
        Severity.MEDIUM: 0,
        Severity.LOW: 0,
        Severity.INFO: 0
    }

    for result in results:
        status_counts[result.status] += 1
        # فقط اگر FAIL باشد شدت را چسباندیم (می‌توان تغییر داد)
        if result.status == CheckStatus.FAIL:
            severity_counts[result.severity] += 1

    return status_counts, severity_counts