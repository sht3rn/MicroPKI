"""Изменение статуса сертификатов и причины отзыва."""
import logging
from contextlib import closing
from datetime import datetime, timezone
from cryptography import x509
from .database import connect
from .serial import normalize
from . import audit

REASONS = {
    'unspecified': x509.ReasonFlags.unspecified,
    'keyCompromise': x509.ReasonFlags.key_compromise,
    'cACompromise': x509.ReasonFlags.ca_compromise,
    'affiliationChanged': x509.ReasonFlags.affiliation_changed,
    'superseded': x509.ReasonFlags.superseded,
    'cessationOfOperation': x509.ReasonFlags.cessation_of_operation,
    'certificateHold': x509.ReasonFlags.certificate_hold,
    'removeFromCRL': x509.ReasonFlags.remove_from_crl,
    'privilegeWithdrawn': x509.ReasonFlags.privilege_withdrawn,
    'aACompromise': x509.ReasonFlags.aa_compromise,
}

def normalize_reason(reason):
    for name in REASONS:
        if name.lower() == reason.lower(): return name
    raise ValueError('Неизвестная причина отзыва')

@audit.tracked('revoke', lambda args: __import__('pathlib').Path(args['db_path']).parent)
def revoke(db_path, serial, reason):
    serial = normalize(serial)
    reason = normalize_reason(reason)
    with closing(connect(db_path)) as connection:
        connection.execute('BEGIN IMMEDIATE')
        row = connection.execute('SELECT * FROM certificates WHERE serial_hex=?', (serial,)).fetchone()
        if row is None: raise ValueError('Сертификат не найден')
        if row['status'] == 'revoked':
            logging.warning('Сертификат %s уже отозван', serial)
            return False
        now = datetime.now(timezone.utc).isoformat()
        connection.execute("UPDATE certificates SET status='revoked', revocation_date=?, revocation_reason=? WHERE serial_hex=?", (now, reason, serial))
        connection.commit()
        logging.info('Сертификат %s отозван, причина %s, время %s', serial, reason, now)
        return True
