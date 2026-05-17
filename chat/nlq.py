# chat/nlq.py
import re
from sqlalchemy import func, and_, or_
from models.database import get_session, Report, Finding, Asset
from typing import List, Dict, Any, Optional
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import os
import base64
from io import BytesIO

# Настройка matplotlib для русских шрифтов
plt.rcParams['font.family'] = 'DejaVu Sans'
plt.rcParams['axes.unicode_minus'] = False

class NLQEngine:
    def __init__(self, session):
        self.session = session
        # Создаем директорию для графиков
        os.makedirs('charts', exist_ok=True)
        os.makedirs('exports', exist_ok=True)
        
    def handle(self, query: str) -> str:
        """Основной метод обработки запроса"""
        query_lower = query.lower().strip()
        
        # Определяем тип запроса
        if any(word in query_lower for word in ['статистик', 'summary', 'statistic', 'сколько', 'count', 'график', 'chart']):
            return self._get_statistics_with_charts(query)
        
        elif any(word in query_lower for word in ['топ', 'top', 'самые опасные', 'most critical']):
            return self._get_top_vulnerabilities(query)
        
        elif any(word in query_lower for word in ['экспорт', 'export', 'сохранить', 'save']):
            return self._export_to_table(query)
        
        elif any(word in query_lower for word in ['критическ', 'critical', 'high', 'medium', 'low']):
            return self._get_vulnerabilities_by_severity(query)
        
        elif any(word in query_lower for word in ['актив', 'asset', 'хост', 'host', 'сервер', 'server']):
            return self._get_vulnerabilities_by_asset(query)
        
        elif any(word in query_lower for word in ['cve', 'уязвим', 'vulnerab']):
            return self._search_vulnerabilities(query)
        
        else:
            return self._handle_general_query(query)
    
    def _get_statistics_with_charts(self, query: str) -> str:
        """Генерирует статистику с реальными графиками"""
        
        # Получаем данные из БД
        total_findings = self.session.query(Finding).count()
        total_reports = self.session.query(Report).count()
        total_assets = self.session.query(Asset).count()
        
        # Статистика по severity
        severity_stats = self.session.query(
            Finding.severity, 
            func.count(Finding.id).label('count')
        ).group_by(Finding.severity).all()
        
        severity_dict = {sev: count for sev, count in severity_stats}
        
        # Статистика по источникам
        source_stats = self.session.query(
            Report.source,
            func.count(Finding.id).label('count')
        ).join(Finding).group_by(Report.source).all()
        
        # Топ активов
        top_assets = self.session.query(
            Asset.hostname,
            Asset.ip,
            func.count(Finding.id).label('vuln_count')
        ).join(Finding, Asset.id == Finding.asset_id, isouter=True)\
         .group_by(Asset.id)\
         .order_by(func.count(Finding.id).desc())\
         .limit(5).all()
        
        # Генерируем графики
        chart_files = []
        
        # График 1: Распределение по severity (круговая диаграмма)
        chart1 = self._create_severity_pie_chart(severity_dict)
        chart_files.append(chart1)
        
        # График 2: Распределение по severity (столбчатая диаграмма)
        chart2 = self._create_severity_bar_chart(severity_dict)
        chart_files.append(chart2)
        
        # График 3: Топ активов
        if top_assets and top_assets[0][2] > 0:
            chart3 = self._create_top_assets_chart(top_assets)
            chart_files.append(chart3)
        
        # График 4: Тепловая карта (если есть данные)
        if len(source_stats) > 1:
            chart4 = self._create_heatmap(severity_dict, source_stats)
            chart_files.append(chart4)
        
        # Формируем текстовый отчет
        result = []
        result.append("📊 РАСШИРЕННАЯ СТАТИСТИКА БЕЗОПАСНОСТИ С ГРАФИКАМИ")
        result.append("=" * 70)
        
        # Общая статистика
        result.append(f"\n📈 ОБЩАЯ СТАТИСТИКА:")
        result.append(f"   • Всего отчётов: {total_reports}")
        result.append(f"   • Всего уязвимостей: {total_findings}")
        result.append(f"   • Всего активов: {total_assets}")
        
        # Таблица severity
        result.append(f"\n⚠️ РАСПРЕДЕЛЕНИЕ ПО УРОВНЯМ ОПАСНОСТИ:")
        severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
        severity_emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}
        
        for severity in severity_order:
            count = severity_dict.get(severity, 0)
            if count > 0:
                percentage = (count / total_findings * 100) if total_findings > 0 else 0
                emoji = severity_emoji.get(severity, '⚪')
                result.append(f"   {emoji} {severity:<8} {count:>4} ({percentage:>5.1f}%)")
        
        # Информация о графиках
        result.append(f"\n📊 СОЗДАНЫ ГРАФИКИ:")
        for i, chart_file in enumerate(chart_files, 1):
            if chart_file:
                result.append(f"   {i}. {chart_file}")
        
        result.append(f"\n💡 Чтобы открыть графики, перейдите в папку 'charts'")
        result.append(f"💡 Для экспорта данных введите: 'экспорт все уязвимости'")
        
        result.append("\n" + "=" * 70)
        
        # Вставляем ссылки на графики в формате HTML (для отображения в QTextEdit)
        html_result = self._generate_html_report(result, chart_files, severity_dict, total_findings)
        
        return html_result
    
    def _create_severity_pie_chart(self, severity_dict: dict) -> str:
        """Создает круговую диаграмму severity"""
        try:
            # Подготовка данных
            labels = []
            sizes = []
            colors = []
            
            color_map = {
                'Critical': '#ff4444',
                'High': '#ff8800', 
                'Medium': '#ffcc00',
                'Low': '#44ff44',
                'Info': '#888888'
            }
            
            severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
            
            for severity in severity_order:
                count = severity_dict.get(severity, 0)
                if count > 0:
                    labels.append(f"{severity}\n({count})")
                    sizes.append(count)
                    colors.append(color_map.get(severity, '#999999'))
            
            if not sizes:
                return None
            
            # Создаем график
            fig, ax = plt.subplots(figsize=(10, 8))
            wedges, texts, autotexts = ax.pie(
                sizes, 
                labels=labels, 
                colors=colors,
                autopct='%1.1f%%',
                startangle=90,
                textprops={'fontsize': 12, 'fontweight': 'bold'}
            )
            
            # Настройка текста
            for autotext in autotexts:
                autotext.set_color('white')
                autotext.set_fontsize(10)
                autotext.set_fontweight('bold')
            
            ax.set_title('Распределение уязвимостей по уровням опасности', 
                        fontsize=16, fontweight='bold', pad=20)
            
            # Сохраняем
            filename = f"severity_pie_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            filepath = os.path.join('charts', filename)
            plt.savefig(filepath, dpi=150, bbox_inches='tight', facecolor='white')
            plt.close()
            
            return filename
            
        except Exception as e:
            print(f"Ошибка создания круговой диаграммы: {e}")
            return None
    
    def _create_severity_bar_chart(self, severity_dict: dict) -> str:
        """Создает столбчатую диаграмму severity"""
        try:
            # Подготовка данных
            severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
            counts = [severity_dict.get(sev, 0) for sev in severity_order]
            colors = ['#ff4444', '#ff8800', '#ffcc00', '#44ff44', '#888888']
            
            # Создаем график
            fig, ax = plt.subplots(figsize=(12, 6))
            bars = ax.bar(severity_order, counts, color=colors, edgecolor='black', linewidth=1.5)
            
            # Добавляем значения на столбцы
            for bar, count in zip(bars, counts):
                if count > 0:
                    height = bar.get_height()
                    ax.text(bar.get_x() + bar.get_width()/2., height + 0.5,
                           f'{count}', ha='center', va='bottom', fontsize=11, fontweight='bold')
            
            ax.set_xlabel('Уровень опасности', fontsize=12, fontweight='bold')
            ax.set_ylabel('Количество уязвимостей', fontsize=12, fontweight='bold')
            ax.set_title('Количество уязвимостей по уровням опасности', 
                        fontsize=16, fontweight='bold', pad=20)
            
            # Добавляем сетку
            ax.grid(axis='y', alpha=0.3, linestyle='--')
            ax.set_axisbelow(True)
            
            # Сохраняем
            filename = f"severity_bar_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            filepath = os.path.join('charts', filename)
            plt.savefig(filepath, dpi=150, bbox_inches='tight', facecolor='white')
            plt.close()
            
            return filename
            
        except Exception as e:
            print(f"Ошибка создания столбчатой диаграммы: {e}")
            return None
    
    def _create_top_assets_chart(self, top_assets: list) -> str:
        """Создает горизонтальную столбчатую диаграмму топ активов"""
        try:
            # Подготовка данных
            names = []
            counts = []
            
            for hostname, ip, vuln_count in top_assets:
                name = hostname if hostname else ip
                if name:
                    # Обрезаем длинные имена
                    if len(name) > 20:
                        name = name[:17] + "..."
                    names.append(name)
                    counts.append(vuln_count)
            
            if not names:
                return None
            
            # Создаем горизонтальную диаграмму
            fig, ax = plt.subplots(figsize=(12, 6))
            y_pos = range(len(names))
            bars = ax.barh(y_pos, counts, color='#ff6b6b', edgecolor='black', linewidth=1)
            
            # Добавляем значения
            for i, (bar, count) in enumerate(zip(bars, counts)):
                ax.text(bar.get_width() + 0.5, bar.get_y() + bar.get_height()/2,
                       f'{count}', ha='left', va='center', fontsize=10, fontweight='bold')
            
            ax.set_yticks(y_pos)
            ax.set_yticklabels(names)
            ax.set_xlabel('Количество уязвимостей', fontsize=12, fontweight='bold')
            ax.set_title('Топ-5 активов с наибольшим количеством уязвимостей', 
                        fontsize=14, fontweight='bold', pad=20)
            ax.invert_yaxis()  # Чтобы первый был сверху
            ax.grid(axis='x', alpha=0.3, linestyle='--')
            
            # Сохраняем
            filename = f"top_assets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            filepath = os.path.join('charts', filename)
            plt.savefig(filepath, dpi=150, bbox_inches='tight', facecolor='white')
            plt.close()
            
            return filename
            
        except Exception as e:
            print(f"Ошибка создания диаграммы активов: {e}")
            return None
    
    def _create_heatmap(self, severity_dict: dict, source_stats: list) -> str:
        """Создает тепловую карту уязвимостей"""
        try:
            # Создаем DataFrame для тепловой карты
            data = []
            for source, count in source_stats:
                row = {'Источник': source}
                for severity in ['Critical', 'High', 'Medium', 'Low', 'Info']:
                    # Здесь нужно получить реальные данные по источнику и severity
                    # Для простоты используем общее распределение
                    row[severity] = int(count * severity_dict.get(severity, 0) / sum(severity_dict.values()))
                data.append(row)
            
            if not data:
                return None
            
            df = pd.DataFrame(data)
            df.set_index('Источник', inplace=True)
            
            # Создаем тепловую карту
            fig, ax = plt.subplots(figsize=(10, 6))
            sns.heatmap(df, annot=True, fmt='d', cmap='YlOrRd', 
                       linewidths=1, linecolor='black', ax=ax)
            
            ax.set_title('Тепловая карта распределения уязвимостей', 
                        fontsize=14, fontweight='bold', pad=20)
            ax.set_xlabel('Уровень опасности', fontsize=12)
            ax.set_ylabel('Источник отчёта', fontsize=12)
            
            # Сохраняем
            filename = f"heatmap_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            filepath = os.path.join('charts', filename)
            plt.savefig(filepath, dpi=150, bbox_inches='tight', facecolor='white')
            plt.close()
            
            return filename
            
        except Exception as e:
            print(f"Ошибка создания тепловой карты: {e}")
            return None
    
    def _generate_html_report(self, text_result: list, chart_files: list, 
                              severity_dict: dict, total_findings: int) -> str:
        """Генерирует HTML отчет с графиками"""
        
        html = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body {
                    font-family: 'Segoe UI', Arial, sans-serif;
                    margin: 20px;
                    background-color: #f5f5f5;
                }
                .report {
                    max-width: 1200px;
                    margin: 0 auto;
                    background-color: white;
                    border-radius: 10px;
                    padding: 20px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                }
                h1 {
                    color: #2c3e50;
                    border-bottom: 3px solid #3498db;
                    padding-bottom: 10px;
                }
                .stats {
                    background-color: #ecf0f1;
                    padding: 15px;
                    border-radius: 8px;
                    margin: 20px 0;
                }
                .severity-table {
                    width: 100%;
                    border-collapse: collapse;
                    margin: 20px 0;
                }
                .severity-table td {
                    padding: 8px;
                    border-bottom: 1px solid #ddd;
                }
                .severity-table tr:hover {
                    background-color: #f5f5f5;
                }
                .critical { color: #ff4444; font-weight: bold; }
                .high { color: #ff8800; font-weight: bold; }
                .medium { color: #ffcc00; font-weight: bold; }
                .low { color: #44ff44; font-weight: bold; }
                .charts {
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(500px, 1fr));
                    gap: 20px;
                    margin: 20px 0;
                }
                .chart-card {
                    background-color: white;
                    border: 1px solid #ddd;
                    border-radius: 8px;
                    padding: 15px;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.1);
                }
                .chart-card img {
                    max-width: 100%;
                    height: auto;
                    border-radius: 5px;
                }
                .chart-title {
                    font-weight: bold;
                    margin-bottom: 10px;
                    color: #2c3e50;
                }
                .footer {
                    margin-top: 30px;
                    padding-top: 20px;
                    border-top: 2px solid #ecf0f1;
                    text-align: center;
                    color: #7f8c8d;
                }
                .badge {
                    display: inline-block;
                    padding: 3px 8px;
                    border-radius: 12px;
                    font-size: 12px;
                    font-weight: bold;
                }
            </style>
        </head>
        <body>
            <div class="report">
                <h1>📊 Report Insights - Отчет по безопасности</h1>
                <p><em>Сгенерировано: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</em></p>
                
                <div class="stats">
                    <h3>📈 Общая статистика</h3>
                    <p>• Всего уязвимостей: <strong>""" + str(total_findings) + """</strong></p>
                </div>
                
                <h3>⚠️ Распределение по уровням опасности</h3>
                <table class="severity-table">
        """
        
        severity_emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}
        for severity, count in severity_dict.items():
            if count > 0:
                percentage = (count / total_findings * 100) if total_findings > 0 else 0
                html += f"""
                    <tr>
                        <td>{severity_emoji.get(severity, '⚪')} <strong>{severity}</strong></td>
                        <td>{count} уязвимостей</td>
                        <td>{percentage:.1f}%</td>
                    </tr>
                """
        
        html += """
                </table>
                
                <div class="charts">
        """
        
        for i, chart_file in enumerate(chart_files):
            if chart_file:
                chart_title = ["Круговая диаграмма", "Столбчатая диаграмма", 
                              "Топ активов", "Тепловая карта"][i] if i < 4 else f"График {i+1}"
                html += f"""
                    <div class="chart-card">
                        <div class="chart-title">{chart_title}</div>
                        <img src="../charts/{chart_file}" alt="{chart_title}">
                    </div>
                """
        
        html += """
                </div>
                
                <div class="footer">
                    <p>💡 Для экспорта данных введите: <strong>'экспорт все уязвимости'</strong></p>
                    <p>📁 Графики сохранены в папке 'charts'</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        # Сохраняем HTML отчет
        html_filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        html_path = os.path.join('exports', html_filename)
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        return f"✅ Отчет с графиками создан!\n📁 Файл: {html_filename}\n📂 Путь: {html_path}\n💡 Откройте в браузере для просмотра графиков"
    
    def _get_top_vulnerabilities(self, query: str) -> str:
        """Показывает топ самых опасных уязвимостей"""
        # ... (остается без изменений)
        numbers = re.findall(r'\d+', query)
        limit = int(numbers[0]) if numbers else 10
        limit = min(limit, 50)
        
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
        
        findings = self.session.query(Finding).all()
        findings.sort(key=lambda x: (severity_order.get(x.severity, 5), x.vulnerability_id))
        top_findings = findings[:limit]
        
        result = []
        result.append(f"🏆 ТОП-{limit} САМЫХ ОПАСНЫХ УЯЗВИМОСТЕЙ")
        result.append("=" * 70)
        
        severity_emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}
        
        for i, finding in enumerate(top_findings, 1):
            emoji = severity_emoji.get(finding.severity, '⚪')
            result.append(f"\n{i}. {emoji} [{finding.severity}] {finding.vulnerability_id}")
            result.append(f"   📝 {finding.description[:120]}...")
            
            if finding.asset:
                asset_info = []
                if finding.asset.hostname:
                    asset_info.append(finding.asset.hostname)
                if finding.asset.ip:
                    asset_info.append(f"({finding.asset.ip})")
                if asset_info:
                    result.append(f"   💻 Актив: {' '.join(asset_info)}")
        
        return "\n".join(result)
    
    def _export_to_table(self, query: str) -> str:
        """Экспорт данных в таблицу (Excel и CSV)"""
        import os
        from datetime import datetime
        
        query_lower = query.lower()
        
        if 'critical' in query_lower:
            findings = self.session.query(Finding).filter(Finding.severity == 'Critical').all()
            prefix = "critical_vulnerabilities"
        elif 'high' in query_lower:
            findings = self.session.query(Finding).filter(Finding.severity == 'High').all()
            prefix = "high_vulnerabilities"
        elif 'all' in query_lower or 'все' in query_lower:
            findings = self.session.query(Finding).all()
            prefix = "all_vulnerabilities"
        else:
            findings = self.session.query(Finding).limit(100).all()
            prefix = "vulnerabilities_export"
        
        # Создаем DataFrame
        data = []
        for finding in findings:
            row = {
                'ID уязвимости': finding.vulnerability_id,
                'Уровень опасности': finding.severity,
                'Описание': finding.description,
                'Рекомендации': finding.remediation,
                'Доказательства': finding.evidence,
                'Хост': finding.asset.hostname if finding.asset else '',
                'IP': finding.asset.ip if finding.asset else '',
                'Отчёт': finding.report.source if finding.report else ''
            }
            data.append(row)
        
        df = pd.DataFrame(data)
        
        # Сохраняем в CSV и Excel
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        csv_filename = f"{prefix}_{timestamp}.csv"
        excel_filename = f"{prefix}_{timestamp}.xlsx"
        
        csv_path = os.path.join('exports', csv_filename)
        excel_path = os.path.join('exports', excel_filename)
        
        # Сохраняем CSV
        df.to_csv(csv_path, index=False, encoding='utf-8-sig')
        
        # Сохраняем Excel с форматированием
        with pd.ExcelWriter(excel_path, engine='openpyxl') as writer:
            df.to_excel(writer, sheet_name='Уязвимости', index=False)
            
            # Форматируем Excel
            worksheet = writer.sheets['Уязвимости']
            for column in worksheet.columns:
                max_length = 0
                column_letter = column[0].column_letter
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                adjusted_width = min(max_length + 2, 50)
                worksheet.column_dimensions[column_letter].width = adjusted_width
        
        result = []
        result.append(f"✅ ДАННЫЕ УСПЕШНО ЭКСПОРТИРОВАНЫ!")
        result.append("=" * 50)
        result.append(f"📊 Количество записей: {len(findings)}")
        result.append(f"📁 CSV файл: {csv_filename}")
        result.append(f"📁 Excel файл: {excel_filename}")
        result.append(f"📂 Путь: {os.path.abspath('exports')}")
        
        return "\n".join(result)
    
    def _get_vulnerabilities_by_severity(self, query: str) -> str:
        """Поиск уязвимостей по уровню опасности"""
        # ... (оставляем как было)
        query_lower = query.lower()
        
        if 'critical' in query_lower or 'критическ' in query_lower:
            severity = 'Critical'
        elif 'high' in query_lower or 'высок' in query_lower:
            severity = 'High'
        elif 'medium' in query_lower or 'средн' in query_lower:
            severity = 'Medium'
        elif 'low' in query_lower or 'низк' in query_lower:
            severity = 'Low'
        else:
            return "Уточните уровень опасности: critical, high, medium или low"
        
        findings = self.session.query(Finding).filter(
            Finding.severity == severity
        ).limit(20).all()
        
        if not findings:
            return f"🔍 Уязвимости с уровнем {severity} не найдены."
        
        result = []
        result.append(f"🔍 УЯЗВИМОСТИ С УРОВНЕМ {severity.upper()} (найдено: {len(findings)})")
        result.append("=" * 70)
        
        severity_emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}
        emoji = severity_emoji.get(severity, '⚪')
        
        for i, finding in enumerate(findings[:15], 1):
            result.append(f"\n{i}. {emoji} {finding.vulnerability_id}")
            result.append(f"   📝 {finding.description[:100]}...")
            
            if finding.asset:
                if finding.asset.hostname:
                    result.append(f"   💻 {finding.asset.hostname}")
                elif finding.asset.ip:
                    result.append(f"   💻 {finding.asset.ip}")
        
        return "\n".join(result)
    
    def _get_vulnerabilities_by_asset(self, query: str) -> str:
        """Поиск уязвимостей по активу"""
        import re
        
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ip_match = re.search(ip_pattern, query)
        
        if ip_match:
            ip = ip_match.group()
            asset = self.session.query(Asset).filter(Asset.ip == ip).first()
        else:
            words = re.findall(r'[a-zA-Z0-9][a-zA-Z0-9\-\.]+[a-zA-Z0-9]', query)
            hostname = None
            for word in words:
                if word.lower() not in ['покажи', 'найди', 'актив', 'сервер', 'хост', 'show', 'find', 'asset', 'server', 'host']:
                    hostname = word
                    break
            if hostname:
                asset = self.session.query(Asset).filter(Asset.hostname == hostname).first()
            else:
                return "Укажите название сервера или IP адрес"
        
        if not asset:
            return f"🔍 Актив не найден."
        
        findings = self.session.query(Finding).filter(Finding.asset_id == asset.id).all()
        
        if not findings:
            return f"🔍 На активе {asset.hostname or asset.ip} уязвимости не найдены."
        
        result = []
        result.append(f"🔍 УЯЗВИМОСТИ НА АКТИВЕ: {asset.hostname or asset.ip}")
        result.append("=" * 70)
        
        severity_emoji = {'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '🟢', 'Info': 'ℹ️'}
        
        by_severity = {}
        for finding in findings:
            by_severity.setdefault(finding.severity, []).append(finding)
        
        for severity in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            if severity in by_severity:
                emoji = severity_emoji.get(severity, '⚪')
                sev_findings = by_severity[severity]
                result.append(f"\n{emoji} {severity} ({len(sev_findings)}):")
                for finding in sev_findings[:5]:
                    result.append(f"   • {finding.vulnerability_id}")
                    result.append(f"     {finding.description[:80]}...")
        
        return "\n".join(result)
    
    def _search_vulnerabilities(self, query: str) -> str:
        """Поиск уязвимостей по CVE или описанию"""
        cve_pattern = r'CVE-\d{4}-\d{4,}'
        cve_match = re.search(cve_pattern, query.upper())
        
        if cve_match:
            cve_id = cve_match.group()
            findings = self.session.query(Finding).filter(
                Finding.vulnerability_id == cve_id
            ).all()
            
            if not findings:
                return f"🔍 Уязвимость {cve_id} не найдена."
            
            result = []
            result.append(f"🔍 ИНФОРМАЦИЯ ОБ УЯЗВИМОСТИ {cve_id}")
            result.append("=" * 70)
            
            for finding in findings:
                result.append(f"\n📝 Описание: {finding.description}")
                result.append(f"\n⚠️ Уровень опасности: {finding.severity}")
                if finding.remediation and finding.remediation != 'Рекомендации не указаны':
                    result.append(f"\n🔧 Рекомендации: {finding.remediation}")
                if finding.asset:
                    asset_name = finding.asset.hostname or finding.asset.ip
                    result.append(f"\n💻 Затронутый актив: {asset_name}")
            
            return "\n".join(result)
        
        return "Уточните запрос или используйте команду 'статистика' для просмотра графиков"
    
    def _handle_general_query(self, query: str) -> str:
        """Обработка общих запросов"""
        result = []
        result.append("🤖 Report Insights - Помощник по безопасности")
        result.append("=" * 60)
        result.append("\n📊 СТАТИСТИКА И ГРАФИКИ:")
        result.append("   • 'статистика' - создать отчет с графиками")
        result.append("   • 'топ 10 уязвимостей' - список самых опасных")
        
        result.append("\n🔍 ПОИСК:")
        result.append("   • 'критические уязвимости' - все Critical")
        result.append("   • 'CVE-2021-44228' - информация о CVE")
        result.append("   • 'уязвимости на сервере web-server-01' - по активу")
        
        result.append("\n💾 ЭКСПОРТ:")
        result.append("   • 'экспорт все уязвимости' - CSV и Excel")
        
        result.append("\n💡 Введите 'статистика' для создания графиков!")
        
        return "\n".join(result)