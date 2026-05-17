from dataclasses import dataclass
from typing import List, Dict, Optional
from datetime import datetime

@dataclass
class Finding:
    vulnerability_id: str
    severity: str
    description: str
    remediation: Optional[str] = None
    evidence: Optional[str] = None
    asset: Optional[Dict] = None

@dataclass
class Report:
    source: str
    title: str
    date: datetime
    author: str
    summary: str
    findings: List[Finding]

class ReportParser:
    """Базовый класс для всех парсеров отчётов"""
    
    def parse(self, file_path: str) -> List[Report]:
        """Парсит файл и возвращает список отчётов"""
        raise NotImplementedError("Метод parse должен быть переопределён")