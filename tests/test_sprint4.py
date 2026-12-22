import os
import subprocess
import threading
from pathlib import Path
from cryptography import x509
from micropki import database
from micropki.repository import make_server
from micropki.revocation import REASONS, normalize_reason
from test_sprint2 import chain, call
from test_sprint3 import fetch

def test_reasons():
    assert len(REASONS) == 10
    for reason in REASONS:
        assert normalize_reason(reason.upper()) == reason

def test_revoke_and_update_crl(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'
    out = tmp_path/'issued'
    issued = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', 'client', '--subject', 'CN=client', '--san', 'email:client@example.com', '--key-type', 'ecc', '--out-dir', out)
    assert issued.returncode == 0, issued.stderr
    cert = x509.load_pem_x509_certificate(next(out.glob('*.cert.pem')).read_bytes())
    serial = format(cert.serial_number, 'X')
    output = tmp_path/'updated.crl.pem'
    result = call('revoke', serial, '--db-path', db, '--crl', output, '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password)
    assert result.returncode == 0, result.stderr
    assert x509.load_pem_x509_crl(output.read_bytes()).get_revoked_certificate_by_serial_number(cert.serial_number)

def test_crl_lifecycle(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'
    out = tmp_path/'leaf'
    result = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password, '--template', 'server', '--subject', 'CN=server', '--san', 'dns:example.com', '--key-type', 'ecc', '--out-dir', out)
    assert result.returncode == 0, result.stderr
    cert = x509.load_pem_x509_certificate(next(out.glob('*.cert.pem')).read_bytes())
    serial = format(cert.serial_number, 'X')
    assert database.get(db, serial)['status'] == 'valid'
    result = call('revoke', serial.lower(), '--reason', 'KEYCOMPROMISE', '--db-path', db)
    assert result.returncode == 0, result.stderr
    row = database.get(db, serial)
    assert row['status'] == 'revoked' and row['revocation_reason'] == 'keyCompromise' and row['revocation_date']
    assert call('revoke', serial, '--db-path', db).returncode == 0
    assert call('revoke', 'ABCDEF', '--db-path', db).returncode != 0
    assert call('revoke', serial, '--reason', 'invalid', '--db-path', db).returncode != 0
    arguments = ('gen-crl', '--ca', 'intermediate', '--out-dir', root, '--db-path', db, '--ca-pass-file', password)
    result = call(*arguments)
    assert result.returncode == 0, result.stderr
    path = root/'crl/intermediate.crl.pem'
    crl = x509.load_pem_x509_crl(path.read_bytes())
    entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    assert entry is not None and entry.extensions.get_extension_for_class(x509.CRLReason).value.reason == x509.ReasonFlags.key_compromise
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 1
    openssl = Path(os.environ.get('LOCALAPPDATA', ''))/'MicroPKI/OpenSSL-bin/bin/openssl.exe'
    if openssl.exists():
        result = subprocess.run([str(openssl), 'crl', '-in', str(path), '-CAfile', str(root/'certs/intermediate.cert.pem'), '-noout'], capture_output=True, text=True)
        assert result.returncode == 0 and 'verify OK' in result.stderr
    assert call(*arguments).returncode == 0
    assert x509.load_pem_x509_crl(path.read_bytes()).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 2
    server = make_server('127.0.0.1', 0, db, root/'certs')
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        status, body, media = fetch(f'http://127.0.0.1:{server.server_port}/crl')
        assert status == 200 and body == path.read_bytes() and media == 'application/pkix-crl'
        assert fetch(f'http://127.0.0.1:{server.server_port}/crl?ca=root')[0] == 404
    finally:
        server.shutdown(); server.server_close(); thread.join()
    assert call('gen-crl', '--ca', 'root', '--out-dir', root, '--db-path', db, '--ca-pass-file', password).returncode == 0
    assert (root/'crl/root.crl.pem').exists()
