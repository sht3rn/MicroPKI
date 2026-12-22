"""Создание CSR и запрос сертификата."""
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from .crypto_utils import parse_dn
from .issuance import make_key, algorithm, parse_sans
from . import audit

@audit.tracked('gen_csr', lambda args: Path(args['key_file']).parent)
def generate_csr(subject, kind, size, sans, key_file, csr_file):
    if size not in ((2048, 4096) if kind == 'rsa' else (256, 384)): raise ValueError('Неподдерживаемый размер ключа')
    key = make_key(kind, size=size)
    names = []
    for item in sans:
        category = item.partition(':')[0]
        template = {'dns':'client', 'ip':'server', 'email':'client', 'uri':'code_signing'}.get(category)
        if not template: raise ValueError('Неизвестный тип SAN')
        names.extend(parse_sans([item], template))
    builder = x509.CertificateSigningRequestBuilder().subject_name(parse_dn(subject))
    if names: builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    csr = builder.sign(key, algorithm(key))
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(csr_file, 'xb') as stream: stream.write(csr.public_bytes(serialization.Encoding.PEM))

def request_certificate(csr_file, template, ca_url, output):
    payload = json.dumps({'csr': Path(csr_file).read_text(encoding='ascii'), 'template': template}).encode()
    request = Request(ca_url.rstrip('/') + '/request-cert', data=payload, headers={'Content-Type':'application/json'})
    with urlopen(request, timeout=10) as response: data = response.read()
    x509.load_pem_x509_certificate(data)
    with open(output, 'xb') as stream: stream.write(data)
