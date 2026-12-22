import os
import subprocess
import socket
import ssl
import sys
import threading
from pathlib import Path
import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

def call(*args):
    return subprocess.run([sys.executable, '-m', 'micropki', 'ca', *map(str, args)], capture_output=True, text=True)

@pytest.fixture
def chain(tmp_path):
    secret = tmp_path / 'password'
    secret.write_text('password', encoding='utf-8')
    root = tmp_path / 'pki'
    p = call('init', '--subject', 'CN=Root', '--key-type', 'ecc', '--passphrase-file', secret, '--out-dir', root)
    assert p.returncode == 0, p.stderr
    p = call('issue-intermediate', '--subject', 'CN=Intermediate', '--key-type', 'ecc', '--root-cert', root/'certs/ca.cert.pem', '--root-key', root/'private/ca.key.pem', '--root-pass-file', secret, '--passphrase-file', secret, '--out-dir', root)
    assert p.returncode == 0, p.stderr
    return root, secret

@pytest.mark.parametrize('template,sans,eku', [
    ('server', ['dns:example.com', 'ip:127.0.0.1'], ExtendedKeyUsageOID.SERVER_AUTH),
    ('client', ['email:user@example.com'], ExtendedKeyUsageOID.CLIENT_AUTH),
    ('code_signing', ['uri:https://example.com/code'], ExtendedKeyUsageOID.CODE_SIGNING),
])
def test_issue(chain, tmp_path, template, sans, eku):
    root, secret = chain
    output = tmp_path / template
    args = ['issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', secret, '--template', template, '--subject', 'CN=Subject', '--key-type', 'ecc', '--out-dir', output]
    for value in sans: args.extend(['--san', value])
    result = call(*args)
    assert result.returncode == 0, result.stderr
    certfile = next(output.glob('*.cert.pem'))
    cert = x509.load_pem_x509_certificate(certfile.read_bytes())
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert constraints.critical and not constraints.value.ca
    assert usage.critical and usage.value.digital_signature and not usage.value.key_cert_sign
    assert eku in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert len(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == len(sans)
    assert next(output.glob('*.key.pem')).exists()
    openssl = Path(os.environ.get('LOCALAPPDATA', '')) / 'MicroPKI/OpenSSL-bin/bin/openssl.exe'
    if openssl.exists():
        check = subprocess.run([str(openssl), 'verify', '-CAfile', str(root/'certs/ca.cert.pem'), '-untrusted', str(root/'certs/intermediate.cert.pem'), str(certfile)], capture_output=True, text=True)
        assert check.returncode == 0, check.stderr

def test_invalid_san_and_password(chain, tmp_path):
    root, secret = chain
    common = ['issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', secret, '--template', 'server', '--subject', 'CN=Subject', '--out-dir', tmp_path/'out']
    assert call(*common).returncode != 0
    assert call(*common, '--san', 'email:a@example.com').returncode != 0
    secret.write_text('wrong')
    assert call(*common, '--san', 'dns:example.com').returncode != 0

def test_tls_handshake(chain, tmp_path):
    root, secret = chain
    out = tmp_path / 'tls'
    result = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', secret, '--template', 'server', '--subject', 'CN=localhost', '--san', 'dns:localhost', '--key-type', 'ecc', '--out-dir', out)
    assert result.returncode == 0, result.stderr
    bundle = out / 'chain.pem'
    bundle.write_bytes(next(out.glob('*.cert.pem')).read_bytes() + (root/'certs/intermediate.cert.pem').read_bytes())
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(str(bundle), str(next(out.glob('*.key.pem'))))
    client_context = ssl.create_default_context(cafile=str(root/'certs/ca.cert.pem'))
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        errors = []
        def serve():
            try:
                with listener.accept()[0] as connection:
                    with server_context.wrap_socket(connection, server_side=True) as tls:
                        assert tls.recv(4) == b'ping'
                        tls.sendall(b'pong')
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=serve)
        thread.start()
        with socket.create_connection(listener.getsockname(), timeout=5) as connection:
            with client_context.wrap_socket(connection, server_hostname='localhost') as tls:
                tls.sendall(b'ping')
                assert tls.recv(4) == b'pong'
        thread.join(timeout=5)
        assert not thread.is_alive() and not errors

def test_intermediate_profile(chain):
    root, _ = chain
    cert = x509.load_pem_x509_certificate((root/'certs/intermediate.cert.pem').read_bytes())
    issuer = x509.load_pem_x509_certificate((root/'certs/ca.cert.pem').read_bytes())
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert constraints.critical and constraints.value.ca and constraints.value.path_length == 0
    assert usage.critical and usage.value.key_cert_sign and usage.value.crl_sign
    assert cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier == issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest

def test_rsa_server_usage(chain, tmp_path):
    root, secret = chain
    out = tmp_path/'rsa'
    result = call('issue-cert', '--ca-cert', root/'certs/intermediate.cert.pem', '--ca-key', root/'private/intermediate.key.pem', '--ca-pass-file', secret, '--template', 'server', '--subject', 'CN=localhost', '--san', 'dns:localhost', '--key-type', 'rsa', '--out-dir', out)
    assert result.returncode == 0, result.stderr
    cert = x509.load_pem_x509_certificate(next(out.glob('*.cert.pem')).read_bytes())
    assert cert.public_key().key_size == 2048
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment
