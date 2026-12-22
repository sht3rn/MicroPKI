"""Инициализация корневого удостоверяющего центра."""
import logging
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from .certificates import root_certificate
from .crypto_utils import parse_dn, save_private_key
from . import policy, audit, transparency

@audit.tracked('ca_init', lambda args: args['out_dir'])
def initialize(subject, key_type, key_size, passphrase, out_dir, days):
    policy.validity(days, 'root')
    name = parse_dn(subject)
    if (key_type, key_size) not in [('rsa', 4096), ('ecc', 384)]:
        raise ValueError('Для RSA требуется 4096 бит, для ECC — 384')
    if not passphrase:
        raise ValueError('Парольная фраза пуста')
    if days <= 0:
        raise ValueError('Срок должен быть положительным')
    root = Path(out_dir)
    private, certs = root / 'private', root / 'certs'
    key_path, cert_path, policy_path = private / 'ca.key.pem', certs / 'ca.cert.pem', root / 'policy.txt'
    if any(p.exists() for p in (key_path, cert_path, policy_path)):
        raise FileExistsError('Выходные файлы уже существуют')
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    certs.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        logging.warning('Windows не поддерживает проверку Unix-прав 0o600; настройте ACL закрытого ключа')
    logging.info('Начата генерация ключа')
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096) if key_type == 'rsa' else ec.generate_private_key(ec.SECP384R1())
    logging.info('Генерация ключа завершена')
    logging.info('Начато подписание сертификата')
    cert = root_certificate(key, name, days)
    logging.info('Подписание сертификата завершено')
    save_private_key(key_path, key, passphrase)
    logging.info('Ключ сохранён: %s', key_path.resolve())
    with cert_path.open('xb') as stream:
        stream.write(cert.public_bytes(serialization.Encoding.PEM))
    logging.info('Сертификат сохранён: %s', cert_path.resolve())
    policy_path.write_text(f'Политика 1.0\nНазначение: учебный корневой УЦ MicroPKI\nСубъект: {name.rfc4514_string()}\nСерийный номер: {cert.serial_number:X}\nНачало: {cert.not_valid_before_utc.isoformat()}\nОкончание: {cert.not_valid_after_utc.isoformat()}\nКлюч: {key_type.upper()}-{key_size}\nДата создания: {cert.not_valid_before_utc.date()}\n', encoding='utf-8')
    logging.info('Документ политики сохранён: %s', policy_path.resolve())
    transparency.record(root, cert)
    return cert_path
