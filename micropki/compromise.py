"""Моделирование компрометации и запрет повторного использования ключа."""
import hashlib
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from . import database, revocation, audit

def public_key_hash(key):
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

def reject_compromised(connection, key):
    if connection.execute('SELECT 1 FROM compromised_keys WHERE key_hash=?', (public_key_hash(key),)).fetchone():
        raise ValueError('Ключ скомпрометирован и запрещён к использованию')

@audit.tracked('compromise', lambda args: Path(args['db_path']).parent)
def mark(db_path, cert_path, reason='keyCompromise'):
    if revocation.normalize_reason(reason) != 'keyCompromise': raise ValueError('Для компрометации ключа требуется keyCompromise')
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    serial = format(cert.serial_number, 'X')
    with closing(database.connect(db_path)) as connection:
        connection.execute('BEGIN IMMEDIATE')
        row = connection.execute('SELECT cert_pem FROM certificates WHERE serial_hex=?', (serial,)).fetchone()
        if row is None or x509.load_pem_x509_certificate(row['cert_pem'].encode('ascii')) != cert: raise ValueError('Сертификат отсутствует в базе')
        now = datetime.now(timezone.utc).isoformat()
        connection.execute("UPDATE certificates SET status='revoked', revocation_date=?, revocation_reason='keyCompromise' WHERE serial_hex=?", (now, serial))
        connection.execute('INSERT OR IGNORE INTO compromised_keys (key_hash,serial_hex,detected_at) VALUES (?,?,?)', (public_key_hash(cert.public_key()),serial,now))
        connection.commit()
    return serial
