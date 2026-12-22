"""Демонстрация статусов OCSP через локальный HTTP-сервер."""
import subprocess
import copy
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import Request, urlopen
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as protocol
from asn1crypto import ocsp as asn1_ocsp
from micropki import ocsp, ocsp_responder

def run(*args):
    print('>', ' '.join(map(str, args)), flush=True)
    subprocess.run([sys.executable, '-m', 'micropki', *map(str, args)], check=True)

with tempfile.TemporaryDirectory(prefix='micropki-sprint5-') as temp:
    work = Path(temp); password = work/'password'; password.write_text('demo-password')
    root = work/'pki'; db = root/'micropki.db'
    run('db', 'init', '--db-path', db)
    run('ca', 'init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    run('ca', 'issue-intermediate', '--root-cert', root/'certs/ca.cert.pem', '--root-key', root/'private/ca.key.pem', '--root-pass-file', password, '--subject', 'CN=Intermediate', '--key-type', 'ecc', '--passphrase-file', password, '--out-dir', root)
    common = ['--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password]
    run('ca', 'issue-ocsp-cert', *common, '--subject', 'CN=Responder', '--key-type', 'ecc', '--out-dir', work/'ocsp')
    run('ca', 'issue-cert', *common, '--subject', 'CN=Server', '--template', 'server', '--san', 'dns:localhost', '--key-type', 'ecc', '--out-dir', work/'leaf')
    ca, cert, key = ocsp.load_responder(root/'certs/intermediate.cert.pem', next((work/'ocsp').glob('*.cert.pem')), next((work/'ocsp').glob('*.key.pem')))
    leaf = x509.load_pem_x509_certificate(next((work/'leaf').glob('*.cert.pem')).read_bytes())
    request = protocol.OCSPRequestBuilder().add_certificate(leaf, ca, hashes.SHA1()).add_extension(x509.OCSPNonce(b'demo-nonce'), False).build()
    server = ocsp_responder.make_server('127.0.0.1', 0, db, ca, cert, key)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    def check(request, expected):
        data = request.public_bytes(serialization.Encoding.DER)
        http = Request(f'http://127.0.0.1:{server.server_port}/ocsp', data=data, headers={'Content-Type': 'application/ocsp-request'})
        with urlopen(http, timeout=5) as response: result = protocol.load_der_ocsp_response(response.read())
        assert result.certificate_status == expected
        print('[OK] OCSP', result.certificate_status.name, flush=True)
        return result
    try:
        response = check(request, protocol.OCSPCertStatus.GOOD)
        assert response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce == b'demo-nonce'
        run('ca', 'revoke', format(leaf.serial_number, 'X'), '--reason', 'keyCompromise', '--db-path', db)
        check(request, protocol.OCSPCertStatus.REVOKED)
        unknown = protocol.OCSPRequestBuilder().add_certificate_by_hash(request.issuer_name_hash, request.issuer_key_hash, 999999999, hashes.SHA1()).build()
        check(unknown, protocol.OCSPCertStatus.UNKNOWN)
        multi = asn1_ocsp.OCSPRequest.load(request.public_bytes(serialization.Encoding.DER))
        revoked_entry = multi['tbs_request']['request_list'][0]
        good_entry = copy.deepcopy(revoked_entry); good_entry['req_cert']['serial_number'] = cert.serial_number
        unknown_entry = copy.deepcopy(revoked_entry); unknown_entry['req_cert']['serial_number'] = 999999999
        multi['tbs_request']['request_list'] = asn1_ocsp.Requests([good_entry, copy.deepcopy(revoked_entry), unknown_entry])
        http = Request(f'http://127.0.0.1:{server.server_port}/ocsp', data=multi.dump(), headers={'Content-Type': 'application/ocsp-request'})
        with urlopen(http, timeout=5) as response:
            parsed = protocol.load_der_ocsp_response(response.read())
        statuses = [entry.certificate_status for entry in parsed.responses]
        assert statuses == [protocol.OCSPCertStatus.GOOD, protocol.OCSPCertStatus.REVOKED, protocol.OCSPCertStatus.UNKNOWN]
        assert parsed.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce == b'demo-nonce'
        print('[OK] Один запрос с тремя CertID: GOOD, REVOKED, UNKNOWN; nonce совпадает', flush=True)
    finally:
        server.shutdown(); server.server_close(); thread.join()
