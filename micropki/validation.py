"""Упрощённое построение и проверка пути сертификатов."""
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes

def load_bundle(path):
    return x509.load_pem_x509_certificates(Path(path).read_bytes())

def _validate(cert, intermediates, trusted, at=None):
    now = at or datetime.now(timezone.utc)
    if now.tzinfo is None: raise ValueError('Время проверки должно содержать часовой пояс')
    anchors = {item.fingerprint(hashes.SHA256()) for item in trusted}
    reports = []
    def walk(current, chain):
        if current.fingerprint(hashes.SHA256()) in anchors: return chain
        for issuer in intermediates + trusted:
            if issuer.subject != current.issuer or issuer in chain: continue
            try:
                current.verify_directly_issued_by(issuer)
                if not now >= current.not_valid_before_utc or not now <= current.not_valid_after_utc: raise ValueError('Сертификат просрочен или ещё не действует')
                constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
                if not constraints.ca: raise ValueError('Издатель не является УЦ')
                usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
                if not usage.key_cert_sign: raise ValueError('Издателю запрещена подпись сертификатов')
                below = sum(1 for item in chain[1:] if item.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
                if constraints.path_length is not None and below > constraints.path_length: raise ValueError('Превышена длина пути')
                found = walk(issuer, chain + [issuer])
                if found: return found
            except Exception as error:
                reports.append(f'{current.subject.rfc4514_string()}: {error}')
        return None
    leaf_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    if leaf_constraints.ca: raise ValueError('Ожидался конечный сертификат')
    if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature: raise ValueError('Ключ не разрешён для цифровой подписи')
    chain = walk(cert, [cert])
    if chain is None: raise ValueError('Цепочка не построена. ' + '; '.join(reports))
    return {'success': True, 'chain': chain, 'steps': [f'{item.subject.rfc4514_string()}: подпись, срок и ограничения проверены' for item in chain[:-1]] + ['Доверенный корень найден']}

def validate(cert, intermediates, trusted, at=None):
    try:
        return _validate(cert, intermediates, trusted, at)
    except (ValueError, x509.ExtensionNotFound) as error:
        return {'success': False, 'chain': [], 'steps': [f'{cert.subject.rfc4514_string()}: проверка не пройдена'], 'error': str(error)}
