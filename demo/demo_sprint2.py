"""Демонстрация иерархии и трёх шаблонов сертификатов."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

def run(*args):
    print('>', ' '.join(map(str, args)), flush=True)
    subprocess.run([sys.executable, '-m', 'micropki', 'ca', *map(str, args)], check=True)

with tempfile.TemporaryDirectory(prefix='micropki-sprint2-') as temp:
    directory = Path(temp)
    password = directory / 'pass'
    password.write_text('demo-password', encoding='utf-8')
    root = directory / 'pki'
    run('init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    run('issue-intermediate', '--root-cert', root/'certs/ca.cert.pem', '--root-key', root/'private/ca.key.pem', '--root-pass-file', password, '--subject', 'CN=Intermediate', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    for template, san in [('server', 'dns:example.com'), ('client', 'email:user@example.com'), ('code_signing', 'uri:https://example.com/code')]:
        out = root / template
        run('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--subject', 'CN=Subject', '--template', template, '--san', san, '--key-type', 'ecc', '--out-dir', out)
        openssl = Path(os.environ.get('LOCALAPPDATA', '')) / 'MicroPKI/OpenSSL-bin/bin/openssl.exe'
        if openssl.is_file():
            subprocess.run([str(openssl), 'verify', '-CAfile', str(root/'certs/ca.cert.pem'), '-untrusted', str(root/'certs/intermediate.cert.pem'), str(next(out.glob('*.cert.pem')))], check=True)
    print('[OK] Все три сертификата выпущены')
