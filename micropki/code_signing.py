"""Отделённая подпись файлов и проверка сертификата подписанта."""
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.x509.oid import ExtendedKeyUsageOID
from .validation import load_bundle, validate

def sign(path, key_path, output):
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    data = Path(path).read_bytes()
    if isinstance(key, rsa.RSAPrivateKey): signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePrivateKey): signature = key.sign(data, ec.ECDSA(hashes.SHA256()))
    else: raise ValueError('Неподдерживаемый ключ подписи')
    with open(output, 'xb') as stream: stream.write(signature)

def verify(path, signature_path, cert_path, trusted_path, untrusted_paths):
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.CODE_SIGNING not in eku: raise ValueError('Сертификат не разрешён для подписи кода')
    result = validate(cert, [cert for path in untrusted_paths for cert in load_bundle(path)], load_bundle(trusted_path))
    if not result['success']: raise ValueError(result['error'])
    data, signature = Path(path).read_bytes(), Path(signature_path).read_bytes()
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey): key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePublicKey): key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    else: raise ValueError('Неподдерживаемый ключ подписи')
    return result
