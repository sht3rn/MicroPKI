"""SQLite-хранилище выданных сертификатов."""
import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from .serial import normalize

SCHEMA = '''CREATE TABLE IF NOT EXISTS certificates (
 id INTEGER PRIMARY KEY AUTOINCREMENT, serial_hex TEXT UNIQUE NOT NULL,
 subject TEXT NOT NULL, issuer TEXT NOT NULL, not_before TEXT NOT NULL,
 not_after TEXT NOT NULL, cert_pem TEXT NOT NULL, status TEXT NOT NULL,
 revocation_reason TEXT, revocation_date TEXT, created_at TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_cert_status ON certificates(status);
 CREATE TABLE IF NOT EXISTS compromised_keys (key_hash TEXT PRIMARY KEY, serial_hex TEXT NOT NULL, detected_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS crl_metadata (issuer TEXT PRIMARY KEY, number INTEGER NOT NULL, next_update TEXT NOT NULL);'''

def init_db(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(SCHEMA)
        connection.commit()
    logging.info('База данных инициализирована: %s', path)

def connect(path):
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    return connection

def insert(connection, cert):
    connection.execute('INSERT INTO certificates (serial_hex,subject,issuer,not_before,not_after,cert_pem,status,created_at) VALUES (?,?,?,?,?,?,?,?)',
        (format(cert.serial_number,'X'), cert.subject.rfc4514_string(), cert.issuer.rfc4514_string(), cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat(), cert.public_bytes(serialization.Encoding.PEM).decode('ascii'), 'valid', datetime.now(timezone.utc).isoformat()))
    logging.info('Сертификат добавлен в базу: %X %s', cert.serial_number, cert.subject.rfc4514_string())

def get(path, serial):
    with closing(connect(path)) as connection:
        return connection.execute('SELECT * FROM certificates WHERE serial_hex=?', (normalize(serial),)).fetchone()

def list_certificates(path, status=None, issuer=None, date_from=None, date_to=None):
    clauses, params = [], []
    for field, op, value in [('status','=',status), ('issuer','=',issuer), ('not_before','>=',date_from), ('not_after','<=',date_to)]:
        if value is not None:
            clauses.append(field + op + '?'); params.append(value)
    query = 'SELECT * FROM certificates' + (' WHERE ' + ' AND '.join(clauses) if clauses else '') + ' ORDER BY id'
    with closing(connect(path)) as connection:
        return [dict(row) for row in connection.execute(query, params)]
