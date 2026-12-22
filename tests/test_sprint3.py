import json
from contextlib import closing
import sqlite3
import socket
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import pytest
from micropki import database, serial
from micropki.repository import make_server
from test_sprint2 import chain, call

def fetch(url, method='GET'):
    try:
        with urlopen(Request(url, method=method), timeout=5) as response:
            return response.status, response.read(), response.headers.get_content_type()
    except HTTPError as error:
        return error.code, error.read(), error.headers.get_content_type()

def test_database_and_http(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'
    database.init_db(db)
    database.init_db(db)
    samples = [('server', 'dns:one.test'), ('client', 'email:a@example.com'), ('code_signing', 'dns:code.test'), ('server', 'ip:127.0.0.1'), ('client', 'email:client@example.com')]
    for i, (template, san) in enumerate(samples):
        result = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', template, '--subject', f'CN=sample{i}', '--san', san, '--key-type', 'ecc', '--out-dir', root/'certs')
        assert result.returncode == 0, result.stderr
    records = database.list_certificates(db)
    assert len(records) == 7
    assert len({r['serial_hex'] for r in records}) == len(records)
    assert len(database.list_certificates(db, status='valid', issuer=records[-1]['issuer'])) >= 5
    assert len(database.list_certificates(db, date_from='9999')) == 0
    shown = call('show-cert', records[-1]['serial_hex'].lower(), '--db-path', db)
    assert shown.returncode == 0 and shown.stdout == records[-1]['cert_pem']
    listed = call('list-certs', '--db-path', db, '--format', 'json')
    assert len(json.loads(listed.stdout)) == 7
    with closing(sqlite3.connect(db)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute('INSERT INTO certificates (serial_hex,subject,issuer,not_before,not_after,cert_pem,status,created_at) SELECT serial_hex,subject,issuer,not_before,not_after,cert_pem,status,created_at FROM certificates LIMIT 1')
        numbers = [serial.generate(connection) for _ in range(100)]
        assert len(set(numbers)) == 100
    server = make_server('127.0.0.1', 0, db, root/'certs')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f'http://127.0.0.1:{server.server_port}'
    try:
        for record in records[-5:]:
            status, body, content_type = fetch(base+'/certificate/'+record['serial_hex'].lower())
            assert status == 200 and body.decode() == record['cert_pem'] and content_type == 'application/x-pem-file'
        for name, filename in [('root','ca.cert.pem'), ('intermediate','intermediate.cert.pem')]:
            status, body, _ = fetch(base+'/ca/'+name)
            assert status == 200 and body == (root/'certs'/filename).read_bytes()
        assert fetch(base+'/certificate/XYZ')[0] == 400
        assert fetch(base+'/certificate/ABCDEF')[0] == 404
        assert fetch(base+'/crl')[0] == 404
        assert fetch(base+'/ca/root', 'POST')[0] == 405
    finally:
        server.shutdown(); server.server_close(); thread.join()

def test_database_failure_leaves_no_certificate(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'
    with closing(sqlite3.connect(db)) as connection:
        connection.execute("CREATE TRIGGER reject_insert BEFORE INSERT ON certificates BEGIN SELECT RAISE(ABORT, 'test failure'); END")
        connection.commit()
    output = tmp_path/'failed'
    result = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', 'server', '--subject', 'CN=failed', '--san', 'dns:example.com', '--key-type', 'ecc', '--out-dir', output)
    assert result.returncode != 0
    assert not list(output.glob('*.pem'))

def test_repo_cli(chain):
    root, _ = chain
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([sys.executable, '-m', 'micropki', 'repo', 'serve', '--host', '127.0.0.1', '--port', str(port), '--db-path', str(root/'micropki.db'), '--cert-dir', str(root/'certs')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if process.poll() is not None:
                pytest.fail('Сервер завершился при запуске')
            try:
                status, body, _ = fetch(f'http://127.0.0.1:{port}/ca/root')
                assert status == 200 and body == (root/'certs/ca.cert.pem').read_bytes()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail('Сервер не запустился')
    finally:
        process.terminate()
        process.wait(timeout=5)
