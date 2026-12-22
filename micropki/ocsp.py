"""Формирование ответов OCSP на основе базы сертификатов."""
import hmac
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID
from asn1crypto import ocsp as asn1_ocsp
from . import database
from .issuance import algorithm
from .revocation import REASONS

def load_responder(ca_path, cert_path, key_path):
    ca = x509.load_pem_x509_certificate(Path(ca_path).read_bytes())
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    if key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError('Ключ OCSP не соответствует сертификату')
    cert.verify_directly_issued_by(ca)
    if ExtendedKeyUsageOID.OCSP_SIGNING not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError('Отсутствует расширение OCSPSigning')
    if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
        raise ValueError('Ключ OCSP не разрешён для цифровой подписи')
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Сертификат OCSP не должен быть УЦ')
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError('Сертификат ответчика недействителен по времени')
    return ca, cert, key

def error_response(status):
    return ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(serialization.Encoding.DER)

def _respond_single(data, ca, cert, key, db_path, ttl=60, responder_encoding=ocsp.OCSPResponderEncoding.HASH):
    request = ocsp.load_der_ocsp_request(data)
    if not isinstance(request.hash_algorithm, (hashes.SHA1, hashes.SHA256)):
        raise ValueError('Поддерживаются только SHA-1 и SHA-256')
    reference = ocsp.OCSPRequestBuilder().add_certificate(cert, ca, request.hash_algorithm).build()
    if not (hmac.compare_digest(request.issuer_name_hash, reference.issuer_name_hash) and hmac.compare_digest(request.issuer_key_hash, reference.issuer_key_hash)):
        return error_response(ocsp.OCSPResponseStatus.UNAUTHORIZED), 'unauthorized', request.serial_number
    row = database.get(db_path, format(request.serial_number, 'X'))
    if row is None or row['issuer'] != ca.subject.rfc4514_string():
        status, label = ocsp.OCSPCertStatus.UNKNOWN, 'unknown'
    elif row['status'] == 'revoked':
        status, label = ocsp.OCSPCertStatus.REVOKED, 'revoked'
    else:
        status, label = ocsp.OCSPCertStatus.GOOD, 'good'
    now = datetime.now(timezone.utc)
    revoked_at = datetime.fromisoformat(row['revocation_date']) if label == 'revoked' else None
    reason = REASONS[row['revocation_reason']] if label == 'revoked' else None
    builder = (ocsp.OCSPResponseBuilder().add_response_by_hash(request.issuer_name_hash, request.issuer_key_hash,
        request.serial_number, request.hash_algorithm, status, now, now + timedelta(seconds=ttl), revoked_at, reason)
        .responder_id(responder_encoding, cert).certificates([cert]))
    try:
        nonce = request.extensions.get_extension_for_class(x509.OCSPNonce)
    except x509.ExtensionNotFound:
        pass
    else:
        builder = builder.add_extension(nonce.value, critical=nonce.critical)
    return builder.sign(key, algorithm(key)).public_bytes(serialization.Encoding.DER), label, request.serial_number

def respond(data, ca, cert, key, db_path, ttl=60, responder_encoding=ocsp.OCSPResponderEncoding.HASH):
    """Обработать все CertID и подписать общий ответ."""
    request = asn1_ocsp.OCSPRequest.load(data, strict=True)
    tbs = request['tbs_request']
    if tbs['version'].native != 'v1': raise ValueError('Поддерживается только OCSP v1')
    requests = tbs['request_list']
    if not 1 <= len(requests) <= 100:
        raise ValueError('Запрос должен содержать от 1 до 100 CertID')
    responses, statuses, serials = [], [], []
    first_response = None
    for item in requests:
        single = copy.deepcopy(request)
        single['optional_signature'] = None
        single['tbs_request']['request_list'] = asn1_ocsp.Requests([copy.deepcopy(item)])
        encoded, status, number = _respond_single(single.dump(), ca, cert, key, db_path, ttl, responder_encoding)
        statuses.append(status); serials.append(number)
        if status == 'unauthorized':
            return encoded, status, serials
        parsed = asn1_ocsp.OCSPResponse.load(encoded, strict=True)
        basic = parsed['response_bytes']['response'].parsed
        if first_response is None: first_response = copy.deepcopy(basic)
        responses.append(copy.deepcopy(basic['tbs_response_data']['responses'][0]))
    first_response['tbs_response_data']['responses'] = asn1_ocsp.Responses(responses)
    signed = first_response['tbs_response_data'].dump()
    if isinstance(key, rsa.RSAPrivateKey): signature = key.sign(signed, padding.PKCS1v15(), algorithm(key))
    elif isinstance(key, ec.EllipticCurvePrivateKey): signature = key.sign(signed, ec.ECDSA(algorithm(key)))
    else: raise ValueError('Неподдерживаемый тип ключа ответчика')
    first_response['signature'] = signature
    result = asn1_ocsp.OCSPResponse({'response_status': 'successful', 'response_bytes': {'response_type': 'basic_ocsp_response', 'response': first_response}})
    return result.dump(), ','.join(statuses), serials
