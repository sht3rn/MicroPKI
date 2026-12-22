import subprocess
import sys
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from micropki.crypto_utils import parse_dn

@pytest.mark.parametrize('dn', ['/CN=Test/O=Demo', 'CN=Test,O=Demo'])
def test_dn(dn):
    assert len(parse_dn(dn)) == 2

def test_invalid_dn():
    with pytest.raises(ValueError):
        parse_dn('CN=')

@pytest.mark.parametrize('kind,size', [('ecc', '384'), ('rsa', '4096')])
def test_root(tmp_path, kind, size):
    password = tmp_path / 'secret.pass'
    password.write_bytes(b'test password\n')
    out = tmp_path / 'pki'
    args = [sys.executable, '-m', 'micropki', 'ca', 'init', '--subject', '/CN=Test Root',
            '--key-type', kind, '--key-size', size, '--passphrase-file', str(password), '--out-dir', str(out)]
    result = subprocess.run(args, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    data = (out / 'private/ca.key.pem').read_bytes()
    assert b'BEGIN ENCRYPTED PRIVATE KEY' in data
    with pytest.raises(ValueError):
        serialization.load_pem_private_key(data, b'wrong')
    key = serialization.load_pem_private_key(data, b'test password')
    cert = x509.load_pem_x509_certificate((out / 'certs/ca.cert.pem').read_bytes())
    assert cert.subject == cert.issuer
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.key_cert_sign and usage.crl_sign
    assert cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest == cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    message = b'matching key test'
    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        cert.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    else:
        signature = key.sign(message, ec.ECDSA(hashes.SHA384()))
        cert.public_key().verify(signature, message, ec.ECDSA(hashes.SHA384()))
        cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    assert 'test password' not in result.stderr
    assert subprocess.run(args, capture_output=True).returncode != 0

def test_invalid_key_size(tmp_path):
    password = tmp_path / 'secret.pass'
    password.write_text('password')
    result = subprocess.run([sys.executable, '-m', 'micropki', 'ca', 'init', '--subject', 'CN=Test', '--key-type', 'ecc', '--key-size', '256', '--passphrase-file', str(password), '--out-dir', str(tmp_path / 'pki')], capture_output=True)
    assert result.returncode != 0

@pytest.mark.parametrize('extra', [
    [], ['--subject', 'CN='], ['--subject', 'CN=one', '--subject', 'CN=two'],
    ['--subject', 'CN=Root', '--validity-days', '0'],
])
def test_invalid_cli_arguments(tmp_path, extra):
    password = tmp_path / 'secret.pass'
    password.write_text('sensitive-passphrase')
    args = [sys.executable, '-m', 'micropki', 'ca', 'init', '--passphrase-file', str(password), '--out-dir', str(tmp_path / 'pki'), *extra]
    result = subprocess.run(args, capture_output=True, text=True)
    assert result.returncode != 0
    assert result.stderr
    assert 'sensitive-passphrase' not in result.stderr

def test_missing_password_and_unusable_output(tmp_path):
    base = [sys.executable, '-m', 'micropki', 'ca', 'init', '--subject', 'CN=Root', '--key-type', 'ecc']
    missing = subprocess.run([*base, '--passphrase-file', str(tmp_path / 'absent')], capture_output=True, text=True)
    assert missing.returncode != 0 and missing.stderr
    password = tmp_path / 'secret.pass'
    password.write_text('secret')
    occupied = tmp_path / 'file'
    occupied.write_text('not a directory')
    result = subprocess.run([*base, '--passphrase-file', str(password), '--out-dir', str(occupied)], capture_output=True, text=True)
    assert result.returncode != 0 and result.stderr

def test_log_file_and_policy(tmp_path):
    password = tmp_path / 'secret.pass'
    password.write_text('distinctive-secret')
    log = tmp_path / 'audit.log'
    output = tmp_path / 'pki'
    result = subprocess.run([sys.executable, '-m', 'micropki', 'ca', 'init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', str(password), '--out-dir', str(output), '--log-file', str(log)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    audit = log.read_text()
    assert 'distinctive-secret' not in audit
    assert 'INFO' in audit and 'ca.key.pem' in audit and 'ca.cert.pem' in audit
    policy = (output / 'policy.txt').read_text(encoding='utf-8')
    assert 'Root' in policy and '384' in policy
