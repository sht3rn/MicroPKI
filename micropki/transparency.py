"""Учебный журнал прозрачности сертификатов."""
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from .audit import locked

def record(directory, cert):
    directory = Path(directory)/'audit'
    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    line = f'{datetime.now(timezone.utc).isoformat()}\t{cert.serial_number:X}\t{cert.subject.rfc4514_string()}\t{fingerprint}\n'
    with locked(directory):
        path = directory/'ct.log'
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o644)
        with os.fdopen(fd, 'a', encoding='utf-8') as stream: stream.write(line)
