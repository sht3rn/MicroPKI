"""Самостоятельная демонстрация в изолированном временном каталоге."""
import subprocess
import sys
import tempfile
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

with tempfile.TemporaryDirectory(prefix='micropki-demo-') as temp:
    root = Path(temp)
    password = root / 'password'
    password.write_bytes(b'demonstration password')
    subprocess.run([sys.executable, '-m', 'micropki', 'ca', 'init', '--subject', 'CN=Demo Root', '--key-type', 'ecc', '--passphrase-file', str(password), '--out-dir', str(root / 'pki')], check=True)
    cert = x509.load_pem_x509_certificate((root / 'pki/certs/ca.cert.pem').read_bytes())
    key_data = (root / 'pki/private/ca.key.pem').read_bytes()
    key = serialization.load_pem_private_key(key_data, b'demonstration password')
    signature = key.sign(b'demo', ec.ECDSA(hashes.SHA384()))
    cert.public_key().verify(signature, b'demo', ec.ECDSA(hashes.SHA384()))
    cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    try:
        serialization.load_pem_private_key(key_data, b'wrong')
    except ValueError:
        print('[OK] Неверный пароль отклонён')
    else:
        raise RuntimeError('Неверный пароль принят')
    print('[OK] Сертификат и соответствующий зашифрованный ключ проверены')
