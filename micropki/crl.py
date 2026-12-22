"""Формирование и подпись списков отзыва."""
import logging
import os
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from .database import connect, init_db
from .issuance import load_ca, algorithm
from .revocation import REASONS
from . import audit

@audit.tracked('gen_crl', lambda args: Path(args['db_path']).parent)
def generate(db_path, ca_cert, ca_key, pass_file, output, days=7):
    if days <= 0: raise ValueError('next-update должен быть положительным')
    ca, key = load_ca(ca_cert, ca_key, pass_file)
    if not ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise ValueError('Ключ УЦ не разрешён для подписи CRL')
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    init_db(db_path)
    temporary = None
    logging.info('Начало генерации CRL: %s', ca.subject.rfc4514_string())
    try:
        with closing(connect(db_path)) as connection:
            connection.execute('BEGIN IMMEDIATE')
            issuer = ca.subject.rfc4514_string()
            rows = connection.execute("SELECT * FROM certificates WHERE status='revoked' AND issuer=?", (issuer,)).fetchall()
            previous = connection.execute('SELECT number FROM crl_metadata WHERE issuer=?', (issuer,)).fetchone()
            number = previous['number'] + 1 if previous else 1
            now = datetime.now(timezone.utc)
            next_update = now + timedelta(days=days)
            builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now).next_update(next_update)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value), critical=False)
                .add_extension(x509.CRLNumber(number), critical=False))
            for row in rows:
                entry = (x509.RevokedCertificateBuilder().serial_number(int(row['serial_hex'], 16))
                    .revocation_date(datetime.fromisoformat(row['revocation_date']))
                    .add_extension(x509.CRLReason(REASONS[row['revocation_reason']]), critical=False).build())
                builder = builder.add_revoked_certificate(entry)
            crl = builder.sign(private_key=key, algorithm=algorithm(key))
            data = crl.public_bytes(serialization.Encoding.PEM)
            fd, name = tempfile.mkstemp(prefix='.crl-', dir=output.parent)
            temporary = Path(name)
            with os.fdopen(fd, 'wb') as stream: stream.write(data)
            connection.execute('INSERT INTO crl_metadata(issuer,number,next_update) VALUES (?,?,?) ON CONFLICT(issuer) DO UPDATE SET number=excluded.number,next_update=excluded.next_update', (issuer, number, next_update.isoformat()))
            os.replace(temporary, output)
            temporary = None
            connection.commit()
            logging.info('CRL создан: УЦ=%s записей=%s номер=%s thisUpdate=%s nextUpdate=%s', issuer, len(rows), number, now.isoformat(), next_update.isoformat())
            return output
    except Exception:
        logging.exception('Ошибка генерации CRL')
        raise
    finally:
        if temporary is not None: temporary.unlink(missing_ok=True)
