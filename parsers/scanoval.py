import re
from datetime import datetime
from typing import List, Dict, Any, Optional
from bs4 import BeautifulSoup

try:
    from parsers.base import ReportParser, Report, Finding
except ImportError:
    from base import ReportParser, Report, Finding


class ScanOvalParser(ReportParser):
    
    DATE_FORMATS = [
        '%d.%m.%Y',
        '%Y-%m-%d',
        '%d/%m/%Y',
        '%d.%m.%Y %H:%M:%S',
        '%Y-%m-%d %H:%M:%S'
    ]
    
    # Маппинг уровней опасности из отчета в стандартные
    SEVERITY_MAP = {
        'Критический': 'Critical',
        'Высокий': 'High',
        'Средний': 'Medium',
        'Низкий': 'Low',
        'Недоступно': 'Info',
        'Critical': 'Critical',
        'High': 'High',
        'Medium': 'Medium',
        'Low': 'Low',
        'Info': 'Info'
    }
    
    def parse(self, input_path: str) -> List[Report]:
        """Основной метод парсинга HTML отчета ScanOval"""
        try:
            with open(input_path, 'r', encoding='utf-8') as file:
                soup = BeautifulSoup(file, 'html.parser')
        except Exception as e:
            print(f"Ошибка открытия файла {input_path}: {e}")
            return []
        
        # Извлекаем информацию
        report_info = self._extract_report_info(soup)
        
        # Получаем статистику из отчета
        summary = self._extract_summary(soup)
        
        # Извлекаем все уязвимости
        findings = self._extract_all_findings(soup)
        
        # Обогащаем деталями из секции vulnerabilitiesList
        findings = self._enrich_with_details(soup, findings)
        
        # Получаем дату
        report_date = self._parse_date(report_info)
        
        # Получаем номер отчета для заголовка
        report_id = report_info.get('№ отчета', '')
        if not report_id:
            report_id = report_info.get('Report ID', '')
        
        report_title = f"Отчёт по уязвимостям - {report_id}" if report_id else "Отчёт по уязвимостям"
        
        report = Report(
            source='ScanOval',
            title=report_title,
            date=report_date,
            author=report_info.get('Сканирование выполнил', ''),
            summary=summary,
            findings=findings
        )
        
        print(f"ScanOval парсер: найдено {len(findings)} уязвимостей")
        return [report]
    
    def _extract_report_info(self, soup: BeautifulSoup) -> Dict[str, str]:
        """Извлекает общую информацию об отчете"""
        report_info = {}
        
        # Ищем таблицу с информацией об отчете
        info_table = soup.find('table', class_='reportInfo')
        if info_table:
            for row in info_table.find_all('tr'):
                key_cell = row.find('td', class_='key')
                value_cell = row.find('td', class_='value')
                if key_cell and value_cell:
                    key = key_cell.get_text(strip=True)
                    value = value_cell.get_text(strip=True)
                    report_info[key] = value
        
        # Альтернативный поиск
        if not report_info:
            header_div = soup.find('div', class_=re.compile(r'report[-_]?header', re.I))
            if header_div:
                text = header_div.get_text(strip=True)
                report_match = re.search(r'№\s*отчета[:\s]*(\S+)', text, re.I)
                if report_match:
                    report_info['№ отчета'] = report_match.group(1)
        
        return report_info
    
    def _parse_date(self, report_info: Dict[str, str]) -> Optional[datetime]:
        """Парсит дату из информации об отчете"""
        date_fields = ['Формирование отчета', 'Начало/завершение сканирования', 'Дата', 'Date']
        
        for field in date_fields:
            date_str = report_info.get(field, '')
            if date_str:
                date_match = re.search(r'(\d{2}\.\d{2}\.\d{4})', date_str)
                if date_match:
                    try:
                        return datetime.strptime(date_match.group(1), '%d.%m.%Y')
                    except ValueError:
                        pass
                
                for fmt in self.DATE_FORMATS:
                    try:
                        return datetime.strptime(date_str, fmt)
                    except ValueError:
                        continue
        
        return None
    
    def _extract_summary(self, soup: BeautifulSoup) -> str:
        """Извлекает сводку по уязвимостям из статистической таблицы"""
        summary_lines = []
        
        stat_table = soup.find('table', class_='statTable')
        if stat_table:
            rows = stat_table.find_all('tr')
            for row in rows:
                cells = row.find_all('td')
                if len(cells) >= 2:
                    severity_cell = cells[0]
                    severity_div = severity_cell.find('div')
                    severity = severity_div.get_text(strip=True) if severity_div else cells[0].get_text(strip=True)
                    
                    found = cells[1].get_text(strip=True)
                    total = cells[2].get_text(strip=True) if len(cells) > 2 else ''
                    
                    if found and total:
                        summary_lines.append(f"{severity}: {found} из {total}")
                    elif found:
                        summary_lines.append(f"{severity}: {found}")
        
        return '\n'.join(summary_lines) if summary_lines else "Статистика не найдена"
    
    def _extract_all_findings(self, soup: BeautifulSoup) -> List[Finding]:
        """
        Извлекает все уязвимости из таблицы vulnerabilitiesTbl.
        Правильно обрабатывает строки с уязвимостями и последующие строки с путями к файлам.
        """
        findings = []
        
        # Ищем основную таблицу уязвимостей
        vulnerabilities_table = soup.find('table', class_='vulnerabilitiesTbl')
        
        if not vulnerabilities_table:
            vulnerabilities_table = soup.find('table', class_=re.compile(r'vulnerabilit', re.I))
        
        if not vulnerabilities_table:
            print("Таблица уязвимостей не найдена")
            return findings
        
        # Получаем все строки таблицы
        rows = vulnerabilities_table.find_all('tr')
        i = 0
        
        while i < len(rows):
            row = rows[i]
            
            # Пропускаем заголовок таблицы (thead)
            if row.find_parent('thead'):
                i += 1
                continue
            
            # Пропускаем строки с классом hidden
            if row.get('class') and 'hidden' in row.get('class', []):
                i += 1
                continue
            
            # Находим все ячейки в строке
            cells = row.find_all('td')
            
            # Проверяем, что это строка с уязвимостью (должна иметь 3 ячейки)
            if len(cells) >= 3:
                bdu_cell = cells[0]
                risk_cell = cells[1]
                desc_cell = cells[2]
                
                vuln_id = bdu_cell.get_text(strip=True)
                if not vuln_id:
                    link = bdu_cell.find('a')
                    if link:
                        vuln_id = link.get_text(strip=True)
                
                # Пропускаем пустые ID
                if not vuln_id:
                    i += 1
                    continue
                
                # Извлекаем severity
                severity_div = risk_cell.find('div')
                if severity_div:
                    severity_raw = severity_div.get_text(strip=True)
                else:
                    severity_raw = risk_cell.get_text(strip=True)
                
                severity = self._normalize_severity(severity_raw)
                
                # Извлекаем описание
                description = desc_cell.get_text(' ', strip=True)
                description = ' '.join(description.split())
                
                # Ищем следующую строку с путями к файлам (colspan=2)
                evidence = ''
                if i + 1 < len(rows):
                    next_row = rows[i + 1]
                    next_cells = next_row.find_all('td')
                    # Строка с evidence обычно имеет colspan=2 или содержит пути
                    if len(next_cells) >= 2:
                        # Проверяем наличие класса fileslist или prods
                        if next_row.get('class') and ('fileslist' in str(next_row.get('class')) or 'prods' in str(next_row.get('class'))):
                            # Третья ячейка содержит доказательства
                            if len(next_cells) >= 3:
                                evidence = next_cells[2].get_text(strip=True)
                            else:
                                evidence = next_cells[-1].get_text(strip=True)
                            evidence = ' '.join(evidence.split())
                
                finding = Finding(
                    vulnerability_id=vuln_id,
                    severity=severity,
                    description=description if description and len(description) > 5 else f"Уязвимость {vuln_id}",
                    remediation='',
                    evidence=evidence if evidence else 'Пути к файлам не указаны',
                    asset=None
                )
                findings.append(finding)
            
            i += 1
        
        print(f"Найдено {len(findings)} уязвимостей в таблице")
        return findings
    
    def _enrich_with_details(self, soup: BeautifulSoup, findings: List[Finding]) -> List[Finding]:
        """
        Обогащает уязвимости деталями из секции vulnerabilitiesList.
        Ищет соответствие по ID уязвимости.
        """
        if not findings:
            return findings
        
        # Создаем словарь для быстрого доступа по ID
        findings_dict = {f.vulnerability_id: f for f in findings}
        
        # Ищем блок с детальным описанием всех уязвимостей
        details_div = soup.find('div', class_='vulnerabilitiesList')
        if not details_div:
            # Ищем альтернативные классы
            details_div = soup.find('div', class_=re.compile(r'vulnerabilities?[_-]?list', re.I))
        
        if not details_div:
            print("Блок с деталями не найден")
            return findings
        
        # Находим все секции с уязвимостями (каждая начинается с таблицы vulnerabilitiesListTbl)
        vuln_tables = details_div.find_all('table', class_='vulnerabilitiesListTbl')
        
        if not vuln_tables:
            # Пробуем найти любые таблицы
            vuln_tables = details_div.find_all('table')
        
        enriched_count = 0
        
        for table in vuln_tables:
            # Извлекаем ID уязвимости
            vuln_id = self._extract_vuln_id_from_details(table)
            
            if not vuln_id:
                continue
            
            # Извлекаем remediation (меры по устранению)
            remediation = self._extract_remediation_from_details(table)
            
            # Извлекаем расширенное описание (может быть более полным)
            detailed_description = self._extract_description_from_details(table)
            
            if vuln_id in findings_dict:
                finding = findings_dict[vuln_id]
                if remediation and not finding.remediation:
                    finding.remediation = remediation
                    enriched_count += 1
                if detailed_description and len(detailed_description) > len(finding.description):
                    finding.description = detailed_description
        
        print(f"Обогащено деталями {enriched_count} уязвимостей")
        return findings
    
    def _extract_vuln_id_from_details(self, table: BeautifulSoup) -> Optional[str]:
        """Извлекает ID уязвимости из таблицы деталей"""
        # Ищем строку с классом title или key
        title_row = table.find('td', class_='title')
        if title_row:
            # Взгляд внутрь: может быть ссылка или просто текст
            link = title_row.find('a')
            if link:
                return link.get_text(strip=True)
            return title_row.get_text(strip=True)
        
        # Альтернативно ищем любой элемент с BDU: в тексте
        bdu_text = table.find(text=re.compile(r'BDU:\d{4}-\d{5}'))
        if bdu_text:
            match = re.search(r'(BDU:\d{4}-\d{5})', bdu_text)
            if match:
                return match.group(1)
        
        return None
    
    def _extract_remediation_from_details(self, table: BeautifulSoup) -> str:
        """Извлекает меры по устранению из таблицы деталей"""
        rows = table.find_all('tr')
        
        for idx, row in enumerate(rows):
            key_cell = row.find('td', class_='title')
            if key_cell:
                key_text = key_cell.get_text(strip=True)
                # Ищем ключевые фразы
                if any(phrase in key_text for phrase in ['Возможные меры по устранению', 'Устранение', 'Рекомендации', 'Решение']):
                    # Берем содержимое следующей строки
                    if idx + 1 < len(rows):
                        next_row = rows[idx + 1]
                        value_cells = next_row.find_all('td')
                        if value_cells:
                            # Обычно это ячейка с colspan
                            remediation = value_cells[-1].get_text(' ', strip=True)
                            remediation = ' '.join(remediation.split())
                            # Ограничиваем длину
                            if len(remediation) > 5000:
                                remediation = remediation[:5000] + '...'
                            return remediation
        
        return ''
    
    def _extract_description_from_details(self, table: BeautifulSoup) -> str:
        """Извлекает описание уязвимости из таблицы деталей"""
        rows = table.find_all('tr')
        
        for idx, row in enumerate(rows):
            key_cell = row.find('td', class_='title')
            if key_cell:
                key_text = key_cell.get_text(strip=True)
                if 'Описание уязвимости' in key_text:
                    if idx + 1 < len(rows):
                        next_row = rows[idx + 1]
                        value_cells = next_row.find_all('td')
                        if value_cells:
                            description = value_cells[-1].get_text(' ', strip=True)
                            description = ' '.join(description.split())
                            if len(description) > 2000:
                                description = description[:2000] + '...'
                            return description
        
        return ''
    
    def _normalize_severity(self, severity: str) -> str:
        """Нормализует уровень опасности"""
        # Очищаем строку
        severity_clean = severity.strip()
        severity_clean = re.sub(r'^[●○•]\s*', '', severity_clean)
        
        # Прямое соответствие
        if severity_clean in self.SEVERITY_MAP:
            return self.SEVERITY_MAP[severity_clean]
        
        # Поиск по ключевым словам
        severity_lower = severity_clean.lower()
        if 'критич' in severity_lower:
            return 'Critical'
        if 'высок' in severity_lower:
            return 'High'
        if 'средн' in severity_lower:
            return 'Medium'
        if 'низк' in severity_lower:
            return 'Low'
        if 'информац' in severity_lower:
            return 'Info'
        
        print(f"Неизвестный severity: '{severity}', используем Medium")
        return 'Medium'


__all__ = ['ScanOvalParser']