import os
import copy
import subprocess
import threading
from pathlib import Path
from urllib.request import Request, urlopen
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as protocol
from cryptography.x509.oid import ExtendedKeyUsageOID
from asn1crypto import ocsp as asn1_ocsp
from micropki import ocsp, ocsp_responder
from test_sprint2 import chain, call

@pytest.fixture
def responder(chain, tmp_path):
    root, password = chain
    common = ['--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', password]
    responder_dir = tmp_path/'responder'
    result = call('issue-ocsp-cert', *common, '--subject', 'CN=OCSP', '--key-type', 'ecc', '--key-size', '256', '--out-dir', responder_dir)
    assert result.returncode == 0, result.stderr
    leaf_dir = tmp_path/'leaf'
    result = call('issue-cert', *common, '--subject', 'CN=server', '--template', 'server', '--san', 'dns:localhost', '--key-type', 'ecc', '--out-dir', leaf_dir)
    assert result.returncode == 0, result.stderr
    ca, cert, key = ocsp.load_responder(root/'certs/intermediate.cert.pem', next(responder_dir.glob('*.cert.pem')), next(responder_dir.glob('*.key.pem')))
    leaf = x509.load_pem_x509_certificate(next(leaf_dir.glob('*.cert.pem')).read_bytes())
    return root, ca, cert, key, leaf, leaf_dir, responder_dir

@pytest.mark.parametrize('digest', [hashes.SHA1(), hashes.SHA256()])
@pytest.mark.parametrize('encoding', [protocol.OCSPResponderEncoding.HASH, protocol.OCSPResponderEncoding.NAME])
def test_status_nonce(responder, digest, encoding):
    root, ca, cert, key, leaf, _, _ = responder
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.OCSP_SIGNING in eku
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
    request = protocol.OCSPRequestBuilder().add_certificate(leaf, ca, digest).add_extension(x509.OCSPNonce(b'nonce-value'), False).build()
    der, status, _ = ocsp.respond(request.public_bytes(serialization.Encoding.DER), ca, cert, key, root/'micropki.db', responder_encoding=encoding)
    response = protocol.load_der_ocsp_response(der)
    assert status == 'good' and response.certificate_status == protocol.OCSPCertStatus.GOOD
    assert response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce == b'nonce-value'
    assert call('revoke', format(leaf.serial_number, 'X'), '--reason', 'keyCompromise', '--db-path', root/'micropki.db').returncode == 0
    plain = protocol.OCSPRequestBuilder().add_certificate(leaf, ca, digest).build()
    der, status, _ = ocsp.respond(plain.public_bytes(serialization.Encoding.DER), ca, cert, key, root/'micropki.db', responder_encoding=encoding)
    response = protocol.load_der_ocsp_response(der)
    assert status == 'revoked' and response.revocation_reason == x509.ReasonFlags.key_compromise and response.revocation_time_utc
    with pytest.raises(x509.ExtensionNotFound): response.extensions.get_extension_for_class(x509.OCSPNonce)
    unknown = protocol.OCSPRequestBuilder().add_certificate_by_hash(plain.issuer_name_hash, plain.issuer_key_hash, 999999999, digest).build()
    der, status, _ = ocsp.respond(unknown.public_bytes(serialization.Encoding.DER), ca, cert, key, root/'micropki.db')
    assert status == 'unknown' and protocol.load_der_ocsp_response(der).certificate_status == protocol.OCSPCertStatus.UNKNOWN

def test_http_openssl(responder):
    root, ca, cert, key, leaf, leaf_dir, responder_dir = responder
    server = ocsp_responder.make_server('127.0.0.1', 0, root/'micropki.db', ca, cert, key)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        url = f'http://127.0.0.1:{server.server_port}/ocsp'
        request = Request(url, data=b'garbage', headers={'Content-Type': 'application/ocsp-request'}, method='POST')
        with urlopen(request, timeout=5) as response:
            assert protocol.load_der_ocsp_response(response.read()).response_status == protocol.OCSPResponseStatus.MALFORMED_REQUEST
        openssl = Path(os.environ.get('LOCALAPPDATA', ''))/'MicroPKI/OpenSSL-bin/bin/openssl.exe'
        if openssl.is_file():
            inspected = subprocess.run([str(openssl), 'x509', '-in', str(next(responder_dir.glob('*.cert.pem'))), '-text', '-noout'], capture_output=True, text=True, timeout=15)
            assert inspected.returncode == 0 and 'OCSP Signing' in inspected.stdout and 'Digital Signature' in inspected.stdout
            result = subprocess.run([str(openssl), 'ocsp', '-issuer', str(root/'certs/intermediate.cert.pem'), '-cert', str(next(leaf_dir.glob('*.cert.pem'))), '-url', url, '-CAfile', str(root/'certs/ca.cert.pem'), '-verify_other', str(next(responder_dir.glob('*.cert.pem'))), '-nonce'], capture_output=True, text=True, timeout=15)
            assert result.returncode == 0, result.stdout + result.stderr
            assert ': good' in result.stdout and 'Response verify OK' in result.stderr
    finally:
        server.shutdown(); server.server_close(); thread.join()

@pytest.mark.parametrize('digest', [hashes.SHA1(), hashes.SHA256()])
@pytest.mark.parametrize('encoding', [protocol.OCSPResponderEncoding.HASH, protocol.OCSPResponderEncoding.NAME])
def test_multiple_certids(responder, tmp_path, digest, encoding):
    root, ca, cert, key, leaf, _, responder_dir = responder
    assert call('revoke', format(leaf.serial_number, 'X'), '--reason', 'keyCompromise', '--db-path', root/'micropki.db').returncode == 0
    original = protocol.OCSPRequestBuilder().add_certificate(leaf, ca, digest).add_extension(x509.OCSPNonce(b'multi-nonce'), False).build()
    request = asn1_ocsp.OCSPRequest.load(original.public_bytes(serialization.Encoding.DER))
    entry = request['tbs_request']['request_list'][0]
    good = copy.deepcopy(entry); good['req_cert']['serial_number'] = cert.serial_number
    unknown = copy.deepcopy(entry); unknown['req_cert']['serial_number'] = 999999999
    request['tbs_request']['request_list'] = asn1_ocsp.Requests([good, copy.deepcopy(entry), unknown])
    server = ocsp_responder.make_server('127.0.0.1', 0, root/'micropki.db', ca, cert, key, encoding=encoding)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        http = Request(f'http://127.0.0.1:{server.server_port}/ocsp', data=request.dump(), headers={'Content-Type': 'application/ocsp-request'})
        with urlopen(http, timeout=5) as result:
            assert result.headers.get_content_type() == 'application/ocsp-response'
            data = result.read()
        response = protocol.load_der_ocsp_response(data)
        results = list(response.responses)
        assert [r.serial_number for r in results] == [cert.serial_number, leaf.serial_number, 999999999]
        assert [r.certificate_status for r in results] == [protocol.OCSPCertStatus.GOOD, protocol.OCSPCertStatus.REVOKED, protocol.OCSPCertStatus.UNKNOWN]
        assert results[1].revocation_reason == x509.ReasonFlags.key_compromise
        assert response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce == b'multi-nonce'
        openssl = Path(os.environ.get('LOCALAPPDATA', ''))/'MicroPKI/OpenSSL-bin/bin/openssl.exe'
        if openssl.is_file():
            response_file = tmp_path/'response.der'; response_file.write_bytes(data)
            ca_bundle = tmp_path/'ca-bundle.pem'
            ca_bundle.write_bytes((root/'certs/ca.cert.pem').read_bytes() + (root/'certs/intermediate.cert.pem').read_bytes())
            check = subprocess.run([str(openssl), 'ocsp', '-respin', str(response_file), '-CAfile', str(ca_bundle), '-verify_other', str(next(responder_dir.glob('*.cert.pem'))), '-text'], capture_output=True, text=True, timeout=15)
            assert check.returncode == 0 and 'Response verify OK' in check.stderr, check.stdout + check.stderr
            assert 'Cert Status: good' in check.stdout and 'Cert Status: revoked' in check.stdout and 'Cert Status: unknown' in check.stdout
    finally:
        server.shutdown(); server.server_close(); thread.join()

def test_multiple_rejects_wrong_issuer(responder):
    root, ca, cert, key, leaf, _, _ = responder
    original = protocol.OCSPRequestBuilder().add_certificate(leaf, ca, hashes.SHA1()).build()
    request = asn1_ocsp.OCSPRequest.load(original.public_bytes(serialization.Encoding.DER))
    entry = request['tbs_request']['request_list'][0]
    wrong = copy.deepcopy(entry); wrong['req_cert']['issuer_key_hash'] = b'\0' * 20
    request['tbs_request']['request_list'] = asn1_ocsp.Requests([copy.deepcopy(entry), wrong])
    result, status, _ = ocsp.respond(request.dump(), ca, cert, key, root/'micropki.db')
    assert status == 'unauthorized'
    assert protocol.load_der_ocsp_response(result).response_status == protocol.OCSPResponseStatus.UNAUTHORIZED
