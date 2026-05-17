# test_scanoval.py
from parsers.scanoval import ScanOvalParser
import os

def test_scanoval_parser():
    parser = ScanOvalParser()
    
    # Укажите путь к вашему HTML файлу
    html_file = "scanoval_report.html"  # замените на ваш файл
    
    if not os.path.exists(html_file):
        print(f"Файл {html_file} не найден!")
        print("Создайте тестовый HTML файл или укажите правильный путь")
        return
    
    reports = parser.parse(html_file)
    
    if reports:
        report = reports[0]
        print(f"✓ Отчёт: {report.title}")
        print(f"✓ Дата: {report.date}")
        print(f"✓ Автор: {report.author}")
        print(f"✓ Найдено уязвимостей: {len(report.findings)}")
        
        if report.findings:
            print("\nПервые 5 уязвимостей:")
            for i, finding in enumerate(report.findings[:5], 1):
                print(f"\n{i}. {finding.vulnerability_id} [{finding.severity}]")
                print(f"   Описание: {finding.description[:100]}...")
                if finding.remediation:
                    print(f"   Решение: {finding.remediation[:80]}...")
                if finding.evidence:
                    print(f"   Доказательства: {finding.evidence[:80]}...")
        
        # Статистика по severity
        severity_stats = {}
        for finding in report.findings:
            severity_stats[finding.severity] = severity_stats.get(finding.severity, 0) + 1
        
        print("\nСтатистика по уровням опасности:")
        for severity in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            count = severity_stats.get(severity, 0)
            if count > 0:
                emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}.get(severity, '⚪')
                print(f"  {emoji} {severity}: {count}")
    else:
        print("❌ Отчёты не найдены")

if __name__ == "__main__":
    test_scanoval_parser()