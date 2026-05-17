# debug_db.py
from models.database import get_session, Report, Finding

def debug_database():
    session = get_session()
    
    print("=" * 60)
    print("ДИАГНОСТИКА БАЗЫ ДАННЫХ")
    print("=" * 60)
    
    # Проверяем отчёты
    reports = session.query(Report).all()
    print(f"\n📁 Отчётов в БД: {len(reports)}")
    for report in reports[:5]:
        print(f"   - ID:{report.id} | {report.source} | {report.title[:50]}...")
    
    # Проверяем уязвимости
    findings = session.query(Finding).all()
    print(f"\n⚠️ Уязвимостей в БД: {len(findings)}")
    
    if findings:
        print("\n📋 Примеры уязвимостей:")
        for finding in findings[:5]:
            print(f"\n   🔍 ID: {finding.vulnerability_id}")
            print(f"   📊 Severity: {finding.severity}")
            print(f"   📝 Description: {finding.description[:100]}...")
            if finding.remediation:
                print(f"   🔧 Remediation: {finding.remediation[:100]}...")
    
    # Статистика по severity
    from sqlalchemy import func
    severity_stats = session.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all()
    print(f"\n📊 Статистика по severity:")
    for severity, count in severity_stats:
        print(f"   - {severity}: {count}")
    
    session.close()

if __name__ == "__main__":
    debug_database()