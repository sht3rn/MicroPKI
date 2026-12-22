"""Выпуск промежуточного УЦ и конечных сертификатов."""
import ipaddress
import logging
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from .crypto_utils import parse_dn, save_private_key
from . import database, serial, policy, audit, transparency, compromise

@contextmanager
def issuance_transaction(db_path, issuer):
    database.init_db(db_path)
    connection = database.connect(db_path)
    created = []
    try:
        connection.execute('BEGIN IMMEDIATE')
        existing = connection.execute('SELECT cert_pem FROM certificates WHERE serial_hex=?', (format(issuer.serial_number, 'X'),)).fetchone()
        if existing is None:
            database.insert(connection, issuer)
        elif existing['cert_pem'].encode('ascii') != issuer.public_bytes(serialization.Encoding.PEM):
            raise ValueError('Серийный номер издателя уже принадлежит другому сертификату')
        yield connection, created
        connection.commit()
    except Exception:
        connection.rollback()
        for path in reversed(created):
            try: path.unlink(missing_ok=True)
            except OSError: logging.exception('Не удалось удалить частично созданный файл %s', path)
        raise
    finally:
        connection.close()

def load_ca(cert_file, key_file, pass_file):
    cert = x509.load_pem_x509_certificate(Path(cert_file).read_bytes())
    key = serialization.load_pem_private_key(Path(key_file).read_bytes(), Path(pass_file).read_bytes().rstrip(b'\r\n'))
    if key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError('Ключ не соответствует сертификату УЦ')
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Сертификат издателя не является УЦ')
    if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
        raise ValueError('Ключ издателя не разрешён для подписи сертификатов')
    return cert, key

def make_key(kind, intermediate=False, size=None):
    if kind == 'rsa':
        size = size or (4096 if intermediate else 2048)
        if size < 2048: raise ValueError('RSA должен быть не менее 2048 бит')
        return rsa.generate_private_key(public_exponent=65537, key_size=size)
    size = size or (384 if intermediate else 256)
    if size not in (256, 384): raise ValueError('Поддерживаются кривые P-256 и P-384')
    return ec.generate_private_key(ec.SECP384R1() if size == 384 else ec.SECP256R1())

def algorithm(key):
    return hashes.SHA256() if isinstance(key, rsa.RSAPrivateKey) or isinstance(key.curve, ec.SECP256R1) else hashes.SHA384()

def parse_sans(values, template):
    allowed = {'server': {'dns', 'ip'}, 'client': {'dns', 'email'}, 'code_signing': {'dns', 'uri'}, 'ocsp': {'dns', 'uri'}}[template]
    result = []
    for item in values:
        kind, sep, value = item.partition(':')
        if not sep or kind not in allowed or not value:
            raise ValueError('Недопустимое значение или тип SAN')
        if kind == 'dns': result.append(x509.DNSName(value))
        elif kind == 'ip': result.append(x509.IPAddress(ipaddress.ip_address(value)))
        elif kind == 'email': result.append(x509.RFC822Name(value))
        else:
            if not urlparse(value).scheme: raise ValueError('URI должен содержать схему')
            result.append(x509.UniformResourceIdentifier(value))
    if template == 'server' and not result:
        raise ValueError('Серверному сертификату требуется SAN')
    return result

def build_certificate(csr, issuer, signer, days, is_ca, pathlen=0, template=None, sans=None, serial_number=None):
    if days <= 0: raise ValueError('Срок должен быть положительным')
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(days=days)
    if now < issuer.not_valid_before_utc or expiry > issuer.not_valid_after_utc:
        raise ValueError('Срок сертификата выходит за срок действия издателя')
    builder = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(issuer.subject)
        .public_key(csr.public_key()).serial_number(serial_number or x509.random_serial_number())
        .not_valid_before(now).not_valid_after(expiry)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=pathlen if is_ca else None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=not is_ca, content_commitment=False,
            key_encipherment=not is_ca and template == 'server' and isinstance(csr.public_key(), rsa.RSAPublicKey),
            data_encipherment=False, key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value), critical=False))
    if not is_ca:
        eku = {'server': ExtendedKeyUsageOID.SERVER_AUTH, 'client': ExtendedKeyUsageOID.CLIENT_AUTH, 'code_signing': ExtendedKeyUsageOID.CODE_SIGNING, 'ocsp': ExtendedKeyUsageOID.OCSP_SIGNING}[template]
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        if sans: builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(signer, algorithm(signer))

@audit.tracked('issue_intermediate', lambda bound: Path(bound['args'].db_path).parent if bound['args'].db_path else Path(bound['args'].out_dir))
def issue_intermediate(args):
    policy.validity(args.validity_days, 'intermediate')
    policy.intermediate_pathlen(args.pathlen)
    expected_size = 4096 if args.key_type == 'rsa' else 384
    if args.key_size is not None and args.key_size != expected_size:
        raise ValueError('Для RSA требуется 4096 бит, для ECC — 384')
    issuer, signer = load_ca(args.root_cert, args.root_key, args.root_pass_file)
    if issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0:
        raise ValueError('УЦ не может выпускать подчинённые УЦ')
    password = Path(args.passphrase_file).read_bytes().rstrip(b'\r\n')
    if not password: raise ValueError('Парольная фраза пуста')
    key = make_key(args.key_type, True)
    csr = (x509.CertificateSigningRequestBuilder().subject_name(parse_dn(args.subject))
           .add_extension(x509.BasicConstraints(ca=True, path_length=args.pathlen), critical=True)
           .sign(key, algorithm(key)))
    logging.info('CSR промежуточного УЦ создан')
    root = Path(args.out_dir)
    private, certs = root / 'private', root / 'certs'
    private.mkdir(parents=True, exist_ok=True, mode=0o700); certs.mkdir(parents=True, exist_ok=True)
    key_path, cert_path = private / 'intermediate.key.pem', certs / 'intermediate.cert.pem'
    if key_path.exists() or cert_path.exists(): raise FileExistsError('Файлы промежуточного УЦ уже существуют')
    with issuance_transaction(args.db_path or root / 'micropki.db', issuer) as (connection, created):
        compromise.reject_compromised(connection, csr.public_key())
        cert = build_certificate(csr, issuer, signer, args.validity_days, True, args.pathlen, serial_number=serial.generate(connection))
        database.insert(connection, cert)
        save_private_key(key_path, key, password)
        created.append(key_path)
        with cert_path.open('xb') as f:
            created.append(cert_path)
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    with (root / 'policy.txt').open('a', encoding='utf-8') as f:
        f.write(f'\nПромежуточный УЦ: {cert.subject.rfc4514_string()}\nИздатель: {issuer.subject.rfc4514_string()}\nСерийный номер: {cert.serial_number:X}\nСрок: {cert.not_valid_before_utc.isoformat()} — {cert.not_valid_after_utc.isoformat()}\nКлюч: {args.key_type.upper()}-{4096 if args.key_type == "rsa" else 384}\nPath length: {args.pathlen}\n')
    logging.info('Сертификат промежуточного УЦ подписан и сохранён')
    transparency.record(Path(args.db_path).parent if args.db_path else root, cert)
    return cert_path

@audit.tracked('issue', lambda bound: Path(bound['args'].db_path).parent if bound['args'].db_path else Path(bound['args'].ca_cert).parent.parent)
def issue_leaf(args):
    policy.validity(args.validity_days, 'leaf')
    issuer, signer = load_ca(args.ca_cert, args.ca_key, args.ca_pass_file)
    csr_path = getattr(args, 'csr', None)
    key = None
    if csr_path:
        csr = x509.load_pem_x509_csr(Path(csr_path).read_bytes())
        if not csr.is_signature_valid: raise ValueError('Неверная подпись CSR')
        policy.csr_signature(csr)
        try:
            constraints = csr.extensions.get_extension_for_class(x509.BasicConstraints).value
            if constraints.ca: raise ValueError('CSR конечного сертификата не может запрашивать CA=true')
        except x509.ExtensionNotFound: pass
        try: names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound: names = []
        mapping = {x509.DNSName:'dns', x509.IPAddress:'ip', x509.RFC822Name:'email', x509.UniformResourceIdentifier:'uri'}
        requested = []
        for name in names:
            if type(name) not in mapping: raise ValueError('Неподдерживаемый тип SAN в CSR')
            requested.append(mapping[type(name)] + ':' + str(name.value))
        sans = parse_sans(requested, args.template)
    else:
        if not args.subject: raise ValueError('Укажите --subject или --csr')
        sans = parse_sans(args.san, args.template)
        key = make_key(args.key_type, size=getattr(args, 'key_size', None))
        csr = x509.CertificateSigningRequestBuilder().subject_name(parse_dn(args.subject)).sign(key, algorithm(key))
    policy.subject_key(csr.public_key())
    policy.names(args.template, sans)
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    db_path = args.db_path or Path(args.ca_cert).parent.parent / 'micropki.db'
    with issuance_transaction(db_path, issuer) as (connection, created):
        compromise.reject_compromised(connection, csr.public_key())
        cert = build_certificate(csr, issuer, signer, args.validity_days, False, template=args.template, sans=sans, serial_number=serial.generate(connection))
        stem = format(cert.serial_number, 'x')
        key_path, cert_path = out / (stem + '.key.pem'), out / (stem + '.cert.pem')
        database.insert(connection, cert)
        if key is not None:
            data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(key_path)
            with os.fdopen(fd, 'wb') as f: f.write(data)
        with cert_path.open('xb') as f:
            created.append(cert_path)
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None: logging.warning('Закрытый ключ конечного субъекта сохранён без шифрования: %s', key_path)
    if key is not None and args.log_file:
        print('Предупреждение: закрытый ключ конечного субъекта сохранён без шифрования', file=sys.stderr)
    if key is not None and os.name == 'nt': logging.warning('На Windows настройте ACL для закрытого ключа')
    logging.info('Выпущен сертификат: шаблон=%s субъект=%s SAN=%s серийный=%X', args.template, args.subject, args.san, cert.serial_number)
    transparency.record(Path(db_path).parent, cert)
    return cert_path
