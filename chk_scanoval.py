# check_scanoval.py
import sys
import os

# Проверяем содержимое файла
file_path = r'c:\Users\bakun\Documents\ReportInsightMVP\parsers\scanoval.py'

print("=" * 60)
print("ПРОВЕРКА ФАЙЛА scanoval.py")
print("=" * 60)

if os.path.exists(file_path):
    print(f"✅ Файл найден: {file_path}")
    
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    print(f"\n📄 Размер файла: {len(content)} символов")
    print(f"\n📋 Первые 500 символов файла:")
    print("-" * 60)
    print(content[:500])
    print("-" * 60)
    
    # Проверяем наличие класса
    if 'class ScanOvalParser' in content:
        print("\n✅ Класс 'ScanOvalParser' найден в файле")
    else:
        print("\n❌ Класс 'ScanOvalParser' НЕ найден в файле")
        
        # Ищем другие классы
        import re
        classes = re.findall(r'class\s+(\w+)', content)
        if classes:
            print(f"   Найденные классы: {classes}")
    
    # Проверяем синтаксис
    try:
        compile(content, file_path, 'exec')
        print("\n✅ Синтаксис файла корректен")
    except SyntaxError as e:
        print(f"\n❌ Синтаксическая ошибка: {e}")
    
else:
    print(f"❌ Файл НЕ найден: {file_path}")

print("\n" + "=" * 60)
print("ПРОВЕРКА ИМПОРТА")
print("=" * 60)

# Добавляем путь
sys.path.insert(0, r'c:\Users\bakun\Documents\ReportInsightMVP')

try:
    # Пробуем импортировать модуль
    module = __import__('parsers.scanoval', fromlist=['ScanOvalParser'])
    print(f"✅ Модуль загружен: {module}")
    
    # Проверяем атрибуты модуля
    attrs = [attr for attr in dir(module) if not attr.startswith('_')]
    print(f"   Доступные атрибуты: {attrs}")
    
    if hasattr(module, 'ScanOvalParser'):
        print("✅ ScanOvalParser найден в модуле")
        ScanOvalParser = getattr(module, 'ScanOvalParser')
        print(f"   Тип: {type(ScanOvalParser)}")
    else:
        print("❌ ScanOvalParser НЕ найден в модуле")
        
except Exception as e:
    print(f"❌ Ошибка импорта: {e}")
    import traceback
    traceback.print_exc()