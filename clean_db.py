# clean_and_reimport.py
from models.database import get_session, Report, Finding, Asset

def clean_database():
    session = get_session()
    
    print("🗑️ Очистка базы данных...")
    findings_deleted = session.query(Finding).delete()
    reports_deleted = session.query(Report).delete()
    assets_deleted = session.query(Asset).delete()
    session.commit()
    
    print(f"   Удалено уязвимостей: {findings_deleted}")
    print(f"   Удалено отчётов: {reports_deleted}")
    print(f"   Удалено активов: {assets_deleted}")
    
    session.close()
    print("\n✅ База данных очищена. Теперь можно импортировать отчёты заново.")

if __name__ == "__main__":
    clean_database()