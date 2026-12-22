"""Разбор имени и безопасное сохранение ключей."""
import os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

OIDS = {'CN': NameOID.COMMON_NAME, 'O': NameOID.ORGANIZATION_NAME,
        'OU': NameOID.ORGANIZATIONAL_UNIT_NAME, 'C': NameOID.COUNTRY_NAME,
        'ST': NameOID.STATE_OR_PROVINCE_NAME, 'L': NameOID.LOCALITY_NAME,
        'emailAddress': NameOID.EMAIL_ADDRESS, 'EMAIL': NameOID.EMAIL_ADDRESS}

def parse_dn(value):
    if not value or not value.strip():
        raise ValueError('Пустое имя субъекта')
    parts = value[1:].split('/') if value.startswith('/') else value.split(',')
    attributes = []
    for part in parts:
        key, separator, val = part.partition('=')
        key, val = key.strip(), val.strip()
        if not separator or key not in OIDS or not val:
            raise ValueError('Неверный формат DN')
        attributes.append(x509.NameAttribute(OIDS[key], val))
    return x509.Name(attributes)

def save_private_key(path, key, passphrase):
    path = Path(path)
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(passphrase))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    except Exception:
        path.unlink(missing_ok=True)
        raise
