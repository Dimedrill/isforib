import sys
import os

# Добавляем корневую папку проекта в путь поиска модулей
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtWidgets import QApplication, QMainWindow, QTextEdit, QPushButton, QVBoxLayout, QWidget, QLabel, QFileDialog, QHBoxLayout, QGroupBox, QProgressBar, QFrame, QSplitter
from PySide6.QtCore import QThread, Signal, QTimer, Qt
from PySide6.QtGui import QFont, QPalette, QColor
from chat.nlq import NLQEngine
from models.database import get_session
from pathlib import Path
from parsers.maxpatrol import MaxPatrolParser
from parsers.pt_nad import PTNADParser
from parsers.scanoval import ScanOvalParser

class ImportWorker(QThread):
    """Поток для импорта файлов без блокировки интерфейса"""
    progress = Signal(str)
    finished = Signal(dict)
    error = Signal(str)
    
    def __init__(self, files):
        super().__init__()
        self.files = files
    
    def run(self):
        total_reports = 0
        maxpatrol_count = 0
        ptnad_count = 0
        scanoval_count = 0
        errors = []
        
        for i, fname in enumerate(self.files):
            try:
                self.progress.emit(f"📄 {i+1}/{len(self.files)}: {os.path.basename(fname)}")
                
                if fname.lower().endswith('.csv'):
                    parser = MaxPatrolParser()
                    reports = parser.parse(fname)
                    count = self._save_reports(reports)
                    maxpatrol_count += count
                    
                elif fname.lower().endswith('.json'):
                    parser = PTNADParser()
                    reports = parser.parse(fname)
                    count = self._save_reports(reports)
                    ptnad_count += count
                    
                elif fname.lower().endswith(('.html', '.htm')):
                    parser = ScanOvalParser()
                    reports = parser.parse(fname)
                    count = self._save_reports(reports)
                    scanoval_count += count
                    
                else:
                    errors.append(f"❌ Неподдерживаемый формат: {os.path.basename(fname)}")
                    
            except Exception as e:
                errors.append(f"❌ Ошибка в файле {os.path.basename(fname)}: {str(e)}")
        
        total_reports = maxpatrol_count + ptnad_count + scanoval_count
        
        result = {
            'total': total_reports,
            'maxpatrol': maxpatrol_count,
            'pt_nad': ptnad_count,
            'scanoval': scanoval_count,
            'errors': errors,
            'files_count': len(self.files)
        }
        
        self.finished.emit(result)
    
    def _save_reports(self, reports: list):
        from models.database import get_session, Report as ORMReport, Finding as ORMFinding, Asset as ORMAsset
        
        sess = get_session()
        reports_saved = 0
        
        for rep in reports:
            try:
                report_orm = ORMReport(
                    source=rep.source,
                    title=rep.title,
                    date=rep.date,
                    author=rep.author,
                    summary=rep.summary,
                    status='Imported'
                )
                sess.add(report_orm)
                sess.flush()

                for finding_data in rep.findings:
                    asset_id = None
                    
                    if finding_data.asset:
                        if isinstance(finding_data.asset, dict):
                            hostname = finding_data.asset.get('hostname', '')
                            ip = finding_data.asset.get('ip', '')
                        else:
                            asset_str = str(finding_data.asset)
                            hostname = asset_str
                            ip = asset_str if '.' in asset_str else ''
                        
                        if hostname or ip:
                            existing_asset = sess.query(ORMAsset).filter(
                                ORMAsset.hostname == hostname,
                                ORMAsset.ip == ip
                            ).first()
                            
                            if existing_asset:
                                asset_id = existing_asset.id
                            else:
                                asset = ORMAsset(hostname=hostname, ip=ip)
                                sess.add(asset)
                                sess.flush()
                                asset_id = asset.id

                    finding_orm = ORMFinding(
                        report_id=report_orm.id,
                        asset_id=asset_id,
                        vulnerability_id=finding_data.vulnerability_id,
                        severity=finding_data.severity,
                        description=finding_data.description,
                        remediation=finding_data.remediation,
                        evidence=finding_data.evidence
                    )
                    sess.add(finding_orm)
                
                reports_saved += 1
                
            except Exception as e:
                print(f"Ошибка сохранения отчета {rep.title}: {e}")
                continue
        
        sess.commit()
        sess.close()
        return reports_saved

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Report Insights - Security Analysis Platform")
        self.setMinimumSize(1200, 750)
        
        # Применяем стиль
        self.apply_styles()
        
        # Создаем виджеты
        self.create_widgets()
        
        # Создаем layout
        self.create_layout()
        
        # Инициализация БД и NLQ
        self.db = get_session()
        self.nlq = NLQEngine(self.db)
        
        # Счетчики для статистики
        self.stats = {'maxpatrol': 0, 'pt_nad': 0, 'scanoval': 0}
        
        # Переменная для хранения потока импорта
        self.import_thread = None
        
        # Флаг для кнопок экспорта
        self.export_buttons_frame = None
        
        # Приветственное сообщение
        self.show_welcome_message()

    def apply_styles(self):
        """Применяет CSS стили для приложения"""
        self.setStyleSheet("""
            QMainWindow {
                background-color: #f5f7fa;
            }
            
            QGroupBox {
                font-size: 13px;
                font-weight: bold;
                border: 2px solid #e1e5ea;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: white;
            }
            
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 15px;
                padding: 0 10px 0 10px;
                color: #2c3e50;
            }
            
            QPushButton {
                background-color: #3498db;
                color: white;
                border: none;
                border-radius: 6px;
                padding: 8px 16px;
                font-size: 13px;
                font-weight: bold;
            }
            
            QPushButton:hover {
                background-color: #2980b9;
            }
            
            QPushButton:pressed {
                background-color: #21618c;
            }
            
            QPushButton:disabled {
                background-color: #bdc3c7;
                color: #7f8c8d;
            }
            
            QTextEdit {
                border: 2px solid #e1e5ea;
                border-radius: 6px;
                padding: 8px;
                font-size: 12px;
                background-color: white;
                font-family: 'Consolas', 'Courier New', monospace;
            }
            
            QTextEdit:focus {
                border-color: #3498db;
            }
            
            QLabel {
                color: #2c3e50;
                font-size: 12px;
                font-weight: bold;
            }
            
            QProgressBar {
                border: 2px solid #e1e5ea;
                border-radius: 6px;
                text-align: center;
                background-color: white;
                height: 20px;
            }
            
            QProgressBar::chunk {
                background-color: #3498db;
                border-radius: 4px;
            }
            
            QFrame#separator {
                background-color: #e1e5ea;
                max-height: 1px;
            }
            
            QSplitter::handle {
                background-color: #e1e5ea;
                width: 2px;
            }
            
            QSplitter::handle:hover {
                background-color: #3498db;
            }
        """)
    
    def create_widgets(self):
        """Создает все виджеты приложения"""
        # === ЛЕВАЯ ПАНЕЛЬ ===
        # Заголовок
        self.title_label = QLabel("🛡️ Report Insights")
        title_font = QFont("Arial", 16, QFont.Weight.Bold)
        self.title_label.setFont(title_font)
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title_label.setStyleSheet("color: #2c3e50; padding: 10px;")
        
        self.subtitle_label = QLabel("Анализ безопасности и управление уязвимостями")
        self.subtitle_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.subtitle_label.setStyleSheet("color: #7f8c8d; font-size: 10px; margin-bottom: 20px;")
        
        # Разделитель
        self.separator = QFrame()
        self.separator.setFrameShape(QFrame.Shape.HLine)
        self.separator.setObjectName("separator")
        
        # Группа для импорта
        self.import_group = QGroupBox("📥 Импорт данных")
        self.btn_import = QPushButton("📁 Импорт отчетов")
        self.btn_import.setMinimumHeight(40)
        self.btn_import.clicked.connect(self.import_reports)
        
        import_layout = QVBoxLayout()
        import_layout.addWidget(self.btn_import)
        self.import_group.setLayout(import_layout)
        
        # Группа для управления данными
        self.data_group = QGroupBox("📊 Управление данными")
        self.btn_show_stats = QPushButton("📈 Показать статистику")
        self.btn_show_stats.setMinimumHeight(40)
        self.btn_show_stats.clicked.connect(self.show_stats)
        
        self.btn_clear_stats = QPushButton("🗑️ Очистить статистику")
        self.btn_clear_stats.setMinimumHeight(40)
        self.btn_clear_stats.clicked.connect(self.clear_stats)
        
        data_layout = QVBoxLayout()
        data_layout.addWidget(self.btn_show_stats)
        data_layout.addWidget(self.btn_clear_stats)
        self.data_group.setLayout(data_layout)
        
        # Группа для запроса
        self.query_group = QGroupBox("💬 Запрос")
        self.input = QTextEdit()
        self.input.setMaximumHeight(150)
        self.input.setPlaceholderText("Введите ваш запрос здесь...\n\nПримеры:\n• статистика - полный отчет с графиками\n• топ 10 - самые опасные уязвимости\n• критические - все Critical уязвимости\n• CVE-2021-44228 - поиск по CVE")
        
        self.btn_query = QPushButton("🚀 Отправить запрос")
        self.btn_query.setMinimumHeight(40)
        self.btn_query.setStyleSheet("""
            QPushButton {
                background-color: #27ae60;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #229954;
            }
        """)
        self.btn_query.clicked.connect(self.handle)
        
        self.btn_clear = QPushButton("🗑️ Очистить вывод")
        self.btn_clear.setMinimumHeight(40)
        self.btn_clear.clicked.connect(self.clear_output)
        
        query_layout = QVBoxLayout()
        query_layout.addWidget(self.input)
        query_layout.addWidget(self.btn_query)
        query_layout.addWidget(self.btn_clear)
        self.query_group.setLayout(query_layout)
        
        # Статусная панель
        self.status_label = QLabel("✅ Готов к работе")
        self.status_label.setStyleSheet("""
            QLabel {
                padding: 8px;
                background-color: #e8f5e9;
                border-radius: 6px;
                color: #2e7d32;
                font-weight: bold;
            }
        """)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setRange(0, 0)
        
        # === ПРАВАЯ ПАНЕЛЬ ===
        self.output_label = QLabel("📄 Результат анализа")
        self.output_label.setStyleSheet("font-size: 13px; padding: 5px;")
        
        self.output = QTextEdit()
        self.output.setReadOnly(True)
    
    def create_layout(self):
        """Создает двухпанельный layout"""
        # Левая панель
        left_panel = QWidget()
        left_layout = QVBoxLayout()
        left_layout.addWidget(self.title_label)
        left_layout.addWidget(self.subtitle_label)
        left_layout.addWidget(self.separator)
        left_layout.addSpacing(10)
        left_layout.addWidget(self.import_group)
        left_layout.addWidget(self.data_group)
        left_layout.addWidget(self.query_group)
        left_layout.addStretch()
        left_layout.addWidget(self.progress_bar)
        left_layout.addWidget(self.status_label)
        left_layout.setSpacing(10)
        left_layout.setContentsMargins(10, 10, 10, 10)
        left_panel.setLayout(left_layout)
        left_panel.setMaximumWidth(450)
        left_panel.setMinimumWidth(350)
        
        # Правая панель
        right_panel = QWidget()
        right_layout = QVBoxLayout()
        right_layout.addWidget(self.output_label)
        right_layout.addWidget(self.output)
        right_layout.setContentsMargins(10, 10, 10, 10)
        right_panel.setLayout(right_layout)
        
        # Создаем сплиттер для разделения панелей
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left_panel)
        splitter.addWidget(right_panel)
        splitter.setSizes([400, 800])  # Начальные размеры
        
        # Центральный виджет
        central_widget = QWidget()
        main_layout = QVBoxLayout()
        main_layout.addWidget(splitter)
        main_layout.setContentsMargins(0, 0, 0, 0)
        central_widget.setLayout(main_layout)
        
        self.setCentralWidget(central_widget)
    
    def show_welcome_message(self):
        """Показывает приветственное сообщение"""
        welcome_text = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                         ДОБРО ПОЖАЛОВАТЬ!                                    ║
╚══════════════════════════════════════════════════════════════════════════════╝

🎯 Report Insights - ваша платформа для анализа безопасности

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📋 Возможности:
   • Импорт отчетов из MaxPatrol, PT NAD и ScanOval
   • Автоматическое распознавание форматов файлов (CSV, JSON, HTML)
   • Умный поиск и анализ уязвимостей на естественном языке
   • Детальная статистика и отчетность с графиками

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

💡 Как начать работу:

   1️⃣ Нажмите "📁 Импорт отчетов" на левой панели
   2️⃣ Выберите один или несколько файлов с отчетами
   3️⃣ Дождитесь завершения импорта
   4️⃣ Введите "статистика" для просмотра графиков
   5️⃣ Или задайте вопрос в поле "Запрос" слева

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 Примеры запросов:

   • "статистика" - полный отчет с графиками
   • "топ 10" - список самых опасных уязвимостей
   • "критические" - все Critical уязвимости
   • "CVE-2021-44228" - информация о конкретной CVE
   • "сервер web-server-01" - уязвимости на конкретном активе

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

💪 Советы:
   • После просмотра графиков появятся кнопки для сохранения
   • Графики сохраняются в папку 'charts'
   • Данные экспортируются в папку 'exports' (CSV и Excel)

════════════════════════════════════════════════════════════════════════════════
        """
        self.output.setPlainText(welcome_text)

    def update_status(self, message, is_error=False, is_loading=False):
        """Обновление статуса в интерфейсе"""
        if is_loading:
            self.progress_bar.setVisible(True)
            self.status_label.setStyleSheet("""
                QLabel {
                    padding: 8px;
                    background-color: #fff3e0;
                    border-radius: 6px;
                    color: #e65100;
                    font-weight: bold;
                }
            """)
            self.status_label.setText(f"⏳ {message}")
            self._animate_loading_status(message)
        else:
            self.progress_bar.setVisible(False)
            if hasattr(self, 'loading_timer'):
                self.loading_timer.stop()
            
            if is_error:
                self.status_label.setStyleSheet("""
                    QLabel {
                        padding: 8px;
                        background-color: #ffebee;
                        border-radius: 6px;
                        color: #c62828;
                        font-weight: bold;
                    }
                """)
                self.status_label.setText(f"❌ {message}")
            else:
                self.status_label.setStyleSheet("""
                    QLabel {
                        padding: 8px;
                        background-color: #e8f5e9;
                        border-radius: 6px;
                        color: #2e7d32;
                        font-weight: bold;
                    }
                """)
                self.status_label.setText(f"✅ {message}")
    
    def _animate_loading_status(self, base_message):
        """Анимация статуса загрузки"""
        self.loading_animation_step = 0
        self.loading_base_message = base_message
        
        def update_animation():
            dots = [".", "..", "...", ""][self.loading_animation_step % 4]
            self.status_label.setText(f"⏳ {self.loading_base_message}{dots}")
            self.loading_animation_step += 1
        
        self.loading_timer = QTimer()
        self.loading_timer.timeout.connect(update_animation)
        self.loading_timer.start(500)

    def import_reports(self):
        """Универсальный импорт файлов"""
        files, _ = QFileDialog.getOpenFileNames(
            self, 
            "Выберите файлы для импорта", 
            "", 
            "Все поддерживаемые форматы (*.csv *.json *.html *.htm);;CSV Files (*.csv);;JSON Files (*.json);;HTML Files (*.html *.htm);;All Files (*)"
        )
        if not files:
            return
        
        # Блокируем кнопки
        self.btn_import.setEnabled(False)
        self.btn_show_stats.setEnabled(False)
        self.btn_clear_stats.setEnabled(False)
        self.btn_query.setEnabled(False)
        
        self.update_status(f"Импорт {len(files)} файлов...", is_loading=True)
        self.output.append(f"\n{'='*70}")
        self.output.append(f"🚀 НАЧАЛО ИМПОРТА {len(files)} ФАЙЛОВ")
        self.output.append(f"{'='*70}")
        
        self.import_thread = ImportWorker(files)
        self.import_thread.progress.connect(self.on_import_progress)
        self.import_thread.finished.connect(self.on_import_finished)
        self.import_thread.error.connect(self.on_import_error)
        self.import_thread.start()
    
    def on_import_progress(self, message):
        """Обновление прогресса импорта"""
        self.update_status(message, is_loading=True)
        self.output.append(f"   {message}")
    
    def on_import_finished(self, result):
        """Завершение импорта"""
        if hasattr(self, 'loading_timer'):
            self.loading_timer.stop()
        
        self.output.append(f"\n{'='*70}")
        self.output.append(f"📊 ИТОГО ИМПОРТИРОВАНО: {result['total']} отчётов")
        self.output.append(f"   📊 MaxPatrol: {result['maxpatrol']}")
        self.output.append(f"   🔍 PT NAD: {result['pt_nad']}")
        self.output.append(f"   🛡️ ScanOval: {result['scanoval']}")
        
        if result['errors']:
            self.output.append(f"\n⚠️ ОШИБКИ:")
            for error in result['errors']:
                self.output.append(f"   {error}")
        
        self.output.append(f"{'='*70}\n")
        
        self.stats['maxpatrol'] += result['maxpatrol']
        self.stats['pt_nad'] += result['pt_nad']
        self.stats['scanoval'] += result['scanoval']
        
        self.btn_import.setEnabled(True)
        self.btn_show_stats.setEnabled(True)
        self.btn_clear_stats.setEnabled(True)
        self.btn_query.setEnabled(True)
        
        self.update_status(f"Импортировано {result['total']} отчётов из {result['files_count']} файлов")
        self.progress_bar.setVisible(False)
    
    def on_import_error(self, error_msg):
        """Обработка ошибки импорта"""
        if hasattr(self, 'loading_timer'):
            self.loading_timer.stop()
        
        self.output.append(f"\n❌ КРИТИЧЕСКАЯ ОШИБКА: {error_msg}")
        
        self.btn_import.setEnabled(True)
        self.btn_show_stats.setEnabled(True)
        self.btn_clear_stats.setEnabled(True)
        self.btn_query.setEnabled(True)
        
        self.update_status(f"Ошибка импорта: {error_msg}", is_error=True)
        self.progress_bar.setVisible(False)

    def show_stats(self):
        """Показывает статистику"""
        from models.database import Report, Finding
        from sqlalchemy import func
        
        self.update_status("Загрузка статистики...", is_loading=True)
        
        try:
            reports_count = self.db.query(Report).count()
            findings_count = self.db.query(Finding).count()
            reports_by_source = self.db.query(Report.source, func.count(Report.id)).group_by(Report.source).all()
            findings_by_severity = self.db.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all()
            
            output = []
            output.append("=" * 70)
            output.append("📊 СТАТИСТИКА БАЗЫ ДАННЫХ")
            output.append("=" * 70)
            output.append(f"\n📁 Всего отчётов: {reports_count}")
            output.append(f"⚠️ Всего уязвимостей: {findings_count}")
            
            if reports_by_source:
                output.append("\n📁 Отчёты по источникам:")
                for source, count in reports_by_source:
                    output.append(f"  - {source}: {count}")
            
            if findings_by_severity:
                output.append("\n⚠️ Уязвимости по уровням опасности:")
                severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4, 'Unknown': 5}
                findings_by_severity.sort(key=lambda x: severity_order.get(x[0], 999))
                for severity, count in findings_by_severity:
                    emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️', 'Unknown': '⚪'}.get(severity, '📊')
                    output.append(f"  {emoji} {severity}: {count}")
            
            output.append("\n📄 Последние 5 отчётов:")
            latest_reports = self.db.query(Report).order_by(Report.id.desc()).limit(5).all()
            if latest_reports:
                for report in latest_reports:
                    findings_in_report = self.db.query(Finding).filter(Finding.report_id == report.id).count()
                    date_str = report.date.strftime('%Y-%m-%d') if report.date else 'Дата не указана'
                    output.append(f"  - ID:{report.id} | {report.source} | {date_str} | {findings_in_report} уязвимостей")
            else:
                output.append("  - Нет импортированных отчётов")
            
            output.append("\n💡 Для просмотра графиков введите: 'статистика'")
            output.append("\n" + "=" * 70)
            self.output.append("\n".join(output))
            self.update_status("Статистика загружена")
            
        except Exception as e:
            self.update_status(f"Ошибка: {str(e)}", is_error=True)
        finally:
            if hasattr(self, 'loading_timer'):
                self.loading_timer.stop()
            self.progress_bar.setVisible(False)

    def clear_stats(self):
        """Очищает статистику"""
        from models.database import Report, Finding, Asset
        from PySide6.QtWidgets import QMessageBox
        
        reply = QMessageBox.question(
            self, 
            "Подтверждение очистки", 
            "⚠️ Вы уверены, что хотите удалить ВСЕ данные из базы?\n\nЭто действие нельзя отменить!",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.No:
            return
        
        self.update_status("Очистка базы данных...", is_loading=True)
        
        try:
            reports_count = self.db.query(Report).count()
            findings_count = self.db.query(Finding).count()
            assets_count = self.db.query(Asset).count()
            
            self.db.query(Finding).delete()
            self.db.query(Report).delete()
            self.db.query(Asset).delete()
            self.db.commit()
            
            self.stats = {'maxpatrol': 0, 'pt_nad': 0, 'scanoval': 0}
            
            self.output.append(f"\n🗑️ БАЗА ДАННЫХ ОЧИЩЕНА!")
            self.output.append(f"   Удалено отчётов: {reports_count}")
            self.output.append(f"   Удалено уязвимостей: {findings_count}")
            self.output.append(f"   Удалено активов: {assets_count}")
            self.update_status(f"База данных очищена. Удалено {reports_count} отчётов")
            
        except Exception as e:
            self.update_status(f"Ошибка очистки: {str(e)}", is_error=True)
        finally:
            if hasattr(self, 'loading_timer'):
                self.loading_timer.stop()
            self.progress_bar.setVisible(False)

    def clear_output(self):
        """Очистка вывода"""
        self.output.clear()
        self.show_welcome_message()
        self.update_status("Вывод очищен")

    def handle(self):
        """Обработка запроса"""
        query = self.input.toPlainText().strip()
        if not query:
            self.update_status("Введите запрос", is_error=True)
            return
        
        self.update_status("Обработка запроса...", is_loading=True)
        
        try:
            resp = self.nlq.handle(query)
            
            # Проверяем, является ли ответ HTML (содержит теги)
            if '<html' in resp or '<div' in resp or '<img' in resp:
                self.output.setHtml(resp)  # Отображаем HTML с графиками
                # Добавляем кнопки экспорта
                self.add_export_buttons()
            else:
                self.output.setPlainText(resp)  # Обычный текст
                # Скрываем кнопки если они есть
                self.hide_export_buttons()
            
            self.update_status("Запрос выполнен")
            
        except Exception as e:
            self.update_status(f"Ошибка: {str(e)}", is_error=True)
        finally:
            if hasattr(self, 'loading_timer'):
                self.loading_timer.stop()
            self.progress_bar.setVisible(False)
    
    def add_export_buttons(self):
        """Добавляет временные кнопки экспорта"""
        # Создаем контейнер для кнопок, если его нет
        if self.export_buttons_frame is None:
            self.export_buttons_frame = QWidget()
            layout = QHBoxLayout()
            self.export_buttons_frame.setLayout(layout)
            
            # Кнопка сохранения графиков
            self.btn_save_graphs = QPushButton("📊 Сохранить графики в файлы")
            self.btn_save_graphs.clicked.connect(self.save_graphs)
            layout.addWidget(self.btn_save_graphs)
            
            # Кнопка экспорта данных
            self.btn_export_data = QPushButton("📑 Экспорт данных в Excel/CSV")
            self.btn_export_data.clicked.connect(self.export_data)
            layout.addWidget(self.btn_export_data)
            
            # Добавляем под полем ввода
            self.query_group.layout().addWidget(self.export_buttons_frame)
        
        # Показываем кнопки
        self.export_buttons_frame.setVisible(True)
        
        # Таймер для скрытия кнопок через 60 секунд
        if hasattr(self, 'hide_timer'):
            self.hide_timer.stop()
        self.hide_timer = QTimer()
        self.hide_timer.singleShot(60000, self.hide_export_buttons)
    
    def save_graphs(self):
        """Сохраняет графики в файлы"""
        self.update_status("Сохранение графиков...", is_loading=True)
        try:
            result = self.nlq.save_charts_to_files()
            self.output.append(f"\n{result}")
            self.update_status("Графики сохранены")
        except Exception as e:
            self.update_status(f"Ошибка: {str(e)}", is_error=True)
        finally:
            self.progress_bar.setVisible(False)
    
    def export_data(self):
        """Экспортирует данные"""
        self.update_status("Экспорт данных...", is_loading=True)
        try:
            result = self.nlq.export_all_data()
            self.output.append(f"\n{result}")
            self.update_status("Данные экспортированы")
        except Exception as e:
            self.update_status(f"Ошибка: {str(e)}", is_error=True)
        finally:
            self.progress_bar.setVisible(False)
    
    def hide_export_buttons(self):
        """Скрывает кнопки экспорта"""
        if self.export_buttons_frame:
            self.export_buttons_frame.setVisible(False)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec())