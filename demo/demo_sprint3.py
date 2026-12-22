"""Демонстрация БД, выпуска и HTTP-репозитория."""
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import urlopen
from micropki.database import list_certificates
from micropki.repository import make_server

def run(*args):
    print('>', ' '.join(map(str, args)), flush=True)
    subprocess.run([sys.executable, '-m', 'micropki', *map(str, args)], check=True)

with tempfile.TemporaryDirectory(prefix='micropki-sprint3-') as temp:
    directory = Path(temp)
    password = directory/'password'
    password.write_text('demo-password', encoding='utf-8')
    root = directory/'pki'
    db = root/'micropki.db'
    run('db', 'init', '--db-path', db)
    run('ca', 'init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    run('ca', 'issue-intermediate', '--root-cert', root/'certs/ca.cert.pem', '--root-key', root/'private/ca.key.pem', '--root-pass-file', password, '--subject', 'CN=Intermediate', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    for i, (template, san) in enumerate([('server','dns:localhost'), ('client','email:user@example.com'), ('code_signing','dns:signer.example'), ('server','ip:127.0.0.1'), ('client','email:client@example.com')]):
        run('ca', 'issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', template, '--subject', f'CN=Subject {i}', '--san', san, '--key-type', 'ecc', '--out-dir', root/'certs')
    run('ca', 'list-certs', '--db-path', db)
    records = list_certificates(db)
    assert len(records) == 7 and len({r['serial_hex'] for r in records}) == 7
    server = make_server('127.0.0.1', 0, db, root/'certs')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f'http://127.0.0.1:{server.server_port}'
        for record in records[-5:]:
            with urlopen(base+'/certificate/'+record['serial_hex'], timeout=5) as response:
                assert response.read().decode('ascii') == record['cert_pem']
        for level, filename in [('root','ca.cert.pem'), ('intermediate','intermediate.cert.pem')]:
            with urlopen(base+'/ca/'+level, timeout=5) as response:
                assert response.read() == (root/'certs'/filename).read_bytes()
        print('[OK] Пять сертификатов и сертификаты УЦ получены через HTTP и совпадают с сохранёнными данными')
    finally:
        server.shutdown(); server.server_close(); thread.join()
