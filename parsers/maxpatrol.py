# parsers/maxpatrol.py
from .base import ReportParser, Report, Finding
from datetime import datetime
import csv
import re
import hashlib
from typing import List, Optional

class MaxPatrolParser(ReportParser):
    
    DATE_FORMATS = [
        '%Y-%m-%dT%H:%M:%S',
        '%Y-%m-%d %H:%M:%S',
        '%Y-%m-%d',
        '%d.%m.%Y',
        '%m/%d/%Y',
        '%d/%m/%Y',
        '%Y%m%d',
    ]
    
    def parse(self, input_path: str) -> List[Report]:
        reports: List[Report] = []
        
        with open(input_path, newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            if not rows:
                return reports
            
            # Извлекаем метаданные отчёта
            report_title = f"MaxPatrol Import {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            report_date = datetime.now()
            author = "MaxPatrol System"
            summary = f"Импортировано {len(rows)} уязвимостей из MaxPatrol"
            
            # Создаём список всех уязвимостей
            findings = []
            for row in rows:
                try:
                    finding = self._parse_finding(row)
                    if self._validate_finding(finding):
                        findings.append(finding)
                        # Отладочная информация
                        print(f"Parsed: {finding.vulnerability_id} -> {finding.severity}")
                except Exception as e:
                    print(f"Ошибка парсинга строки: {e}")
                    continue
            
            report = Report(
                source='MaxPatrol 8',
                title=report_title,
                date=report_date,
                author=author,
                summary=summary,
                findings=findings
            )
            reports.append(report)
            
        return reports
    
    def _parse_finding(self, row: dict) -> Finding:
        """Парсит одну уязвимость из строки CSV"""
        
        # Получаем ID уязвимости
        vuln_id = (row.get('vulnerability_id') or 
                  row.get('CVE') or 
                  row.get('VulnerabilityID') or 
                  self._generate_vuln_id(row))
        
        # Получаем severity (ВАЖНО: поддерживаем все варианты)
        severity_raw = (row.get('severity') or  # нижний регистр
                       row.get('Severity') or    # с большой буквы
                       row.get('Severity Level') or 
                       'medium')                 # значение по умолчанию
        
        # Нормализуем severity
        severity = self._normalize_severity(severity_raw)
        
        # Получаем описание
        description = (row.get('description') or 
                      row.get('Description') or 
                      row.get('Summary') or 
                      'Описание отсутствует')
        
        # Получаем remediation
        remediation = (row.get('remediation') or 
                      row.get('Remediation') or 
                      row.get('Solution') or 
                      'Рекомендации не указаны')
        
        # Получаем evidence
        evidence = (row.get('evidence') or 
                   row.get('Evidence') or 
                   '')
        
        # Собираем asset из hostname и ip
        asset = None
        hostname = row.get('hostname') or row.get('Hostname') or row.get('Asset')
        ip = row.get('ip') or row.get('IP') or row.get('Ip')
        
        if hostname and ip:
            asset = {'hostname': hostname, 'ip': ip}
        elif hostname:
            asset = {'hostname': hostname}
        elif ip:
            asset = {'ip': ip}
        
        # Получаем title если есть
        title = row.get('title') or row.get('Title') or ''
        
        # Если title есть и description пустой, используем title
        if title and description == 'Описание отсутствует':
            description = title
        
        return Finding(
            vulnerability_id=str(vuln_id).strip(),
            severity=severity,
            description=str(description).strip(),
            remediation=str(remediation).strip(),
            evidence=str(evidence).strip(),
            asset=asset
        )
    
    def _generate_vuln_id(self, row: dict) -> str:
        """Генерирует ID уязвимости если его нет"""
        desc = (row.get('description') or row.get('Description') or 
               row.get('title') or row.get('Title') or '')
        severity = row.get('severity') or row.get('Severity') or 'Unknown'
        
        unique_str = f"{desc[:100]}_{severity}".encode('utf-8')
        return f"MP-{hashlib.md5(unique_str).hexdigest()[:8]}"
    
    def _normalize_severity(self, severity: str) -> str:
        """Нормализует уровень опасности (КРИТИЧЕСКИ ВАЖНО)"""
        
        # Приводим к нижнему регистру и убираем пробелы
        severity_lower = str(severity).lower().strip()
        
        # Полное соответствие
        if severity_lower in ['critical', 'критический']:
            return 'Critical'
        if severity_lower in ['high', 'высокий']:
            return 'High'
        if severity_lower in ['medium', 'средний']:
            return 'Medium'
        if severity_lower in ['low', 'низкий']:
            return 'Low'
        if severity_lower in ['info', 'информационный']:
            return 'Info'
        
        # Поиск ключевых слов в строке
        if 'critical' in severity_lower or 'критическ' in severity_lower:
            return 'Critical'
        if 'high' in severity_lower or 'высок' in severity_lower:
            return 'High'
        if 'medium' in severity_lower or 'средн' in severity_lower:
            return 'Medium'
        if 'low' in severity_lower or 'низк' in severity_lower:
            return 'Low'
        if 'info' in severity_lower or 'информац' in severity_lower:
            return 'Info'
        
        # Если ничего не подошло
        print(f"Warning: Unknown severity value: '{severity}', defaulting to Medium")
        return 'Medium'
    
    def _validate_finding(self, finding: Finding) -> bool:
        """Валидация уязвимости"""
        if not finding.vulnerability_id:
            return False
        if not finding.description or len(finding.description) < 2:
            return False
        return True