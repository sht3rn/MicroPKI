"""Выпуск, отзыв и проверка подписанного CRL."""
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import urlopen
from cryptography import x509
from micropki.repository import make_server

def run(*args):
    print('>', ' '.join(map(str, args)), flush=True)
    subprocess.run([sys.executable, '-m', 'micropki', *map(str, args)], check=True)

with tempfile.TemporaryDirectory(prefix='micropki-sprint4-') as temp:
    directory = Path(temp); password = directory/'password'; password.write_text('demo-password')
    root = directory/'pki'; db = root/'micropki.db'
    run('db', 'init', '--db-path', db)
    run('ca', 'init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    run('ca', 'issue-intermediate', '--root-cert', root/'certs/ca.cert.pem', '--root-key', root/'private/ca.key.pem', '--root-pass-file', password, '--subject', 'CN=Intermediate', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    out = directory/'leaf'
    run('ca', 'issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', 'server', '--subject', 'CN=localhost', '--san', 'dns:localhost', '--key-type', 'ecc', '--out-dir', out)
    cert = x509.load_pem_x509_certificate(next(out.glob('*.cert.pem')).read_bytes())
    serial = format(cert.serial_number, 'X')
    run('ca', 'revoke', serial, '--reason', 'keyCompromise', '--db-path', db)
    run('ca', 'gen-crl', '--ca', 'intermediate', '--out-dir', root, '--db-path', db, '--ca-pass-file', password)
    path = root/'crl/intermediate.crl.pem'
    crl = x509.load_pem_x509_crl(path.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
    openssl = Path(os.environ.get('LOCALAPPDATA', ''))/'MicroPKI/OpenSSL-bin/bin/openssl.exe'
    if openssl.is_file():
        result = subprocess.run([str(openssl), 'crl', '-in', str(path), '-CAfile', str(root/'certs/intermediate.cert.pem'), '-noout'], capture_output=True, text=True, check=True)
        if 'verify OK' not in result.stderr: raise RuntimeError('OpenSSL не подтвердил подпись CRL')
        print('[OK] Подпись CRL подтверждена OpenSSL')
    server = make_server('127.0.0.1', 0, db, root/'certs')
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        with urlopen(f'http://127.0.0.1:{server.server_port}/crl') as response:
            assert response.read() == path.read_bytes()
        print('[OK] Отозванный сертификат присутствует в CRL, полученном через HTTP')
    finally:
        server.shutdown(); server.server_close(); thread.join()
