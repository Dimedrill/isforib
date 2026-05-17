import json
from datetime import datetime
from typing import List
from .base import ReportParser, Report, Finding

class PTNADParser(ReportParser):
    def parse(self, input_path: str) -> List[Report]:
        reports: List[Report] = []
        
        with open(input_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        if isinstance(data, list):
            reports_data = data
        else:
            reports_data = [data]
        
        for rpt_data in reports_data:
            rpt = rpt_data.get('report', {})
            findings_raw = rpt_data.get('findings', [])
            
            report_date = datetime.now()
            if rpt.get('date'):
                try:
                    report_date = datetime.strptime(rpt['date'], '%Y-%m-%d')
                except:
                    pass
            
            findings = []
            for finding_item in findings_raw:
                asset = finding_item.get('asset')
                if isinstance(asset, str):
                    asset = {'hostname': asset, 'ip': asset if '.' in asset else ''}
                
                finding = Finding(
                    vulnerability_id=finding_item.get('vulnerability_id') or finding_item.get('cve') or '',
                    severity=finding_item.get('severity') or 'Medium',
                    description=finding_item.get('description', ''),
                    remediation=finding_item.get('remediation'),
                    evidence=finding_item.get('evidence'),
                    asset=asset
                )
                findings.append(finding)
            
            report = Report(
                source='PT NAD',
                title=rpt.get('title', 'Untitled'),
                date=report_date,
                author=rpt.get('author', ''),
                summary=rpt.get('summary', ''),
                findings=findings
            )
            reports.append(report)
        
        return reports
