"""Complete JSON report; no credentials are stored."""
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from utils.scoring import get_status_counts

class JSONReportGenerator:
    def __init__(self, results, score, label, hostname):
        self.results, self.score, self.label, self.hostname = results, score, label, hostname

    def generate(self, output_dir):
        directory = Path(output_dir)
        directory.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now()
        statuses, severities = get_status_counts(self.results)
        rows = []
        for result in self.results:
            row = asdict(result)
            row['status'], row['severity'] = result.status.value, result.severity.value
            rows.append(row)
        data = dict(schema_version=1, hostname=self.hostname, score=self.score,
                    label=self.label, timestamp=timestamp.isoformat(), total_checks=len(rows),
                    status_counts={k.value: v for k, v in statuses.items()},
                    severity_counts={k.value: v for k, v in severities.items()}, results=rows)
        filename = directory / f'UbuntuSecurityReport_{timestamp:%Y%m%d_%H%M%S_%f}.json'
        filename.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
        return str(filename)
