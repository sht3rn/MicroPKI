"""Проверка статуса по OCSP и CRL."""
import logging
import os
import hmac
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

def verify_signature(key, signature, data, digest):
    if isinstance(key, rsa.RSAPublicKey): key.verify(signature, data, padding.PKCS1v15(), digest)
    elif isinstance(key, ec.EllipticCurvePublicKey): key.verify(signature, data, ec.ECDSA(digest))
    else: raise ValueError('Неподдерживаемый ключ')

def fetch(source):
    if source.startswith(('http://', 'https://')):
        with urlopen(source, timeout=5) as response: return response.read(4*1024*1024)
    return Path(source).read_bytes()

def ocsp_url(cert):
    try: aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound: return None
    return next((entry.access_location.value for entry in aia if entry.access_method == AuthorityInformationAccessOID.OCSP and isinstance(entry.access_location, x509.UniformResourceIdentifier)), None)

def crl_urls(cert):
    try: points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound: return []
    return [name.value for point in points if point.full_name for name in point.full_name if isinstance(name, x509.UniformResourceIdentifier)]

def check_ocsp(cert, issuer, url):
    nonce = os.urandom(16)
    request = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256()).add_extension(x509.OCSPNonce(nonce), False).build()
    http = Request(url, data=request.public_bytes(serialization.Encoding.DER), headers={'Content-Type':'application/ocsp-request'})
    with urlopen(http, timeout=5) as response: data = response.read(1024*1024)
    result = ocsp.load_der_ocsp_response(data)
    if result.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL: raise ValueError('OCSP вернул ошибку')
    if result.serial_number != cert.serial_number or result.issuer_name_hash != request.issuer_name_hash or result.issuer_key_hash != request.issuer_key_hash: raise ValueError('OCSP ответ относится к другому сертификату')
    if result.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce != nonce: raise ValueError('OCSP nonce не совпадает')
    now = datetime.now(timezone.utc)
    if result.this_update_utc > now or result.next_update_utc is None or result.next_update_utc < now: raise ValueError('OCSP ответ не актуален')
    if not result.certificates: raise ValueError('В ответе отсутствует сертификат ответчика')
    signer = result.certificates[0]
    signer.verify_directly_issued_by(issuer)
    if not signer.not_valid_before_utc <= now <= signer.not_valid_after_utc: raise ValueError('Сертификат ответчика просрочен')
    if ExtendedKeyUsageOID.OCSP_SIGNING not in signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value: raise ValueError('Ответчик не имеет права подписи OCSP')
    if not signer.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature: raise ValueError('Ответчик не имеет права цифровой подписи')
    if result.responder_name is not None and result.responder_name != signer.subject: raise ValueError('Имя ответчика не совпадает')
    if result.responder_key_hash is not None and not hmac.compare_digest(result.responder_key_hash, x509.SubjectKeyIdentifier.from_public_key(signer.public_key()).digest): raise ValueError('Идентификатор ключа ответчика не совпадает')
    verify_signature(signer.public_key(), result.signature, result.tbs_response_bytes, result.signature_hash_algorithm)
    status = result.certificate_status
    if status == ocsp.OCSPCertStatus.REVOKED: return {'status':'revoked', 'source':'ocsp', 'date':result.revocation_time_utc.isoformat(), 'reason':str(result.revocation_reason)}
    if status == ocsp.OCSPCertStatus.GOOD: return {'status':'good', 'source':'ocsp'}
    return {'status':'unknown', 'source':'ocsp'}

def check_crl(cert, issuer, source):
    raw = fetch(source)
    listing = x509.load_pem_x509_crl(raw) if b'-----BEGIN' in raw else x509.load_der_x509_crl(raw)
    now = datetime.now(timezone.utc)
    if listing.issuer != issuer.subject: raise ValueError('Издатель CRL не совпадает')
    if not issuer.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign: raise ValueError('Издателю запрещена подпись CRL')
    if not listing.is_signature_valid(issuer.public_key()): raise ValueError('Неверная подпись CRL')
    if listing.last_update_utc > now or listing.next_update_utc is None or listing.next_update_utc < now: raise ValueError('CRL не актуален')
    entry = listing.get_revoked_certificate_by_serial_number(cert.serial_number)
    if entry is None: return {'status':'good', 'source':'crl'}
    try: reason = str(entry.extensions.get_extension_for_class(x509.CRLReason).value.reason)
    except x509.ExtensionNotFound: reason = 'unspecified'
    return {'status':'revoked', 'source':'crl', 'date':entry.revocation_date_utc.isoformat(), 'reason':reason}

def check_status(cert, issuer, crl=None, url=None):
    cert.verify_directly_issued_by(issuer)
    urls = ([url] if isinstance(url, str) else list(url or []))
    discovered = ocsp_url(cert)
    if discovered: urls.append(discovered)
    for address in dict.fromkeys(urls):
        try:
            result = check_ocsp(cert, issuer, address)
            if result['status'] != 'unknown': return result
        except Exception as error: logging.warning('OCSP недоступен: %s; переход к CRL', error)
    sources = ([crl] if isinstance(crl, str) else list(crl or [])) + crl_urls(cert)
    for source in dict.fromkeys(sources):
        try: return check_crl(cert, issuer, source)
        except Exception as error: logging.warning('CRL недоступен или не подходит (%s): %s', source, error)
    return {'status':'unknown'}
