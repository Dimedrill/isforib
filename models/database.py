from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

Base = declarative_base()

class Report(Base):
    __tablename__ = 'reports'
    id = Column(Integer, primary_key=True)
    source = Column(String, index=True)
    title = Column(String)
    date = Column(DateTime, index=True)
    author = Column(String)
    summary = Column(Text)
    status = Column(String)

    findings = relationship('Finding', back_populates='report')

class Asset(Base):
    __tablename__ = 'assets'
    id = Column(Integer, primary_key=True)
    hostname = Column(String)
    ip = Column(String, index=True)
    os = Column(String)
    owner = Column(String)
    location = Column(String)

class Finding(Base):
    __tablename__ = 'findings'
    id = Column(Integer, primary_key=True)
    report_id = Column(Integer, ForeignKey('reports.id'))
    asset_id = Column(Integer, ForeignKey('assets.id'))
    vulnerability_id = Column(String)
    severity = Column(String)
    description = Column(Text)
    remediation = Column(Text)
    evidence = Column(Text)

    report = relationship('Report', back_populates='findings')
    asset = relationship('Asset')

class Visualization(Base):
    __tablename__ = 'visualizations'
    id = Column(Integer, primary_key=True)
    report_id = Column(Integer, ForeignKey('reports.id'))
    type = Column(String)
    data_blob = Column(Text)

def get_session(db_path='sqlite:///reports.db'):
    engine = create_engine(db_path, echo=False, future=True)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, future=True)()