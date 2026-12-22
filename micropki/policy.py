"""Политика выпуска учебного УЦ."""
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec

def validity(days, kind):
    maximum = {'root':3650, 'intermediate':1825, 'leaf':365}[kind]
    if not 0 < days <= maximum: raise ValueError(f'Политика запрещает срок действия {days} дней')

def intermediate_pathlen(value):
    if value != 0: raise ValueError('Политика требует pathLen=0 для промежуточного УЦ')

def subject_key(key):
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048: raise ValueError('Политика требует RSA не менее 2048 бит')
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1)): raise ValueError('Допустимы кривые P-256 и P-384')
    else: raise ValueError('Алгоритм ключа запрещён политикой')

def csr_signature(csr):
    key = csr.public_key(); subject_key(key)
    digest = csr.signature_hash_algorithm
    if isinstance(key, rsa.RSAPublicKey) and not isinstance(digest, (hashes.SHA256, hashes.SHA384, hashes.SHA512)):
        raise ValueError('Политика запрещает алгоритм подписи CSR')
    if isinstance(key, ec.EllipticCurvePublicKey):
        expected = hashes.SHA256 if isinstance(key.curve, ec.SECP256R1) else hashes.SHA384
        if not isinstance(digest, expected): raise ValueError('Алгоритм подписи CSR не соответствует кривой')

def names(template, sans):
    if template == 'server' and any(isinstance(item, x509.DNSName) and '*' in item.value for item in sans):
        raise ValueError('Политика запрещает wildcard в SAN')
    if template == 'client' and not any(isinstance(item, x509.RFC822Name) for item in sans):
        raise ValueError('Политика требует email в SAN клиентского сертификата')
