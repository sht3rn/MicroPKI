"""Структурированный журнал аудита с хеш-цепочкой."""
import hashlib
import json
import os
import functools
import inspect
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'))

@contextmanager
def locked(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory/'audit.lock').open('a+b') as lock:
        if os.name == 'nt':
            import msvcrt
            lock.seek(0); lock.write(b'0'); lock.flush(); lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try: yield
        finally:
            if os.name == 'nt':
                lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else: fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

def verify_unlocked(log_path, chain_path):
    previous = '0'*64; last_hash = previous
    if not log_path.exists(): raise ValueError('Журнал аудита отсутствует')
    with log_path.open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            try:
                raw = line.rstrip('\n'); entry = json.loads(raw)
                expected = entry['integrity']['hash']
                if entry['integrity']['prev_hash'] != previous: raise ValueError('Нарушена связь с предыдущей записью')
                del entry['integrity']['hash']
                actual = hashlib.sha256(canonical(entry).encode('utf-8')).hexdigest()
                if expected != actual: raise ValueError('Неверный хеш записи')
                previous = hashlib.sha256(raw.encode('utf-8')).hexdigest()
                last_hash = expected
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
                raise ValueError(f'Нарушена целостность записи {number}: {error}') from error
    if not chain_path.exists() or chain_path.read_text(encoding='ascii').strip() != last_hash:
        raise ValueError('Контрольный хеш не соответствует журналу')
    return True

def append(directory, operation, outcome, **details):
    directory = Path(directory); log_path = directory/'audit.log'; chain_path = directory/'chain.dat'
    with locked(directory):
        prev = '0'*64
        if log_path.exists() or chain_path.exists():
            verify_unlocked(log_path, chain_path)
            if log_path.stat().st_size:
                with log_path.open(encoding='utf-8') as stream:
                    for last in stream: pass
                prev = hashlib.sha256(last.rstrip('\n').encode('utf-8')).hexdigest()
        status = 'failure' if outcome in ('failed', 'failure') else ('success' if outcome in ('success', 'stopped') else 'started')
        entry = {'timestamp':datetime.now(timezone.utc).isoformat(timespec='microseconds'), 'level':'AUDIT', 'operation':operation, 'outcome':outcome, 'status':status, 'message':f'{operation}: {outcome}', 'metadata':details, 'details':details, 'integrity':{'prev_hash':prev}}
        digest = hashlib.sha256(canonical(entry).encode('utf-8')).hexdigest()
        entry['integrity']['hash'] = digest
        with log_path.open('a', encoding='utf-8', newline='\n') as stream:
            stream.write(canonical(entry)+'\n'); stream.flush(); os.fsync(stream.fileno())
        tmp = directory/'chain.tmp'
        tmp.write_text(digest+'\n', encoding='ascii')
        os.replace(tmp, chain_path)

def verify(log_path, chain_path):
    log_path, chain_path = Path(log_path), Path(chain_path)
    with locked(log_path.parent): return verify_unlocked(log_path, chain_path)

def ensure(directory):
    directory = Path(directory)
    log_path, chain_path = directory/'audit.log', directory/'chain.dat'
    if not log_path.exists() and not chain_path.exists():
        append(directory, 'audit_init', 'success')
    else:
        verify(log_path, chain_path)

def query(log_path, since=None, until=None, level=None, operation=None, serial=None):
    result = []
    with Path(log_path).open(encoding='utf-8') as stream:
        for line in stream:
            entry = json.loads(line)
            if since and entry['timestamp'] < since: continue
            if until and entry['timestamp'] > until: continue
            if level and entry['level'] != level: continue
            if operation and entry['operation'] != operation: continue
            if serial and entry.get('details', {}).get('serial', '').upper() != serial.upper(): continue
            result.append(entry)
    return result

def tracked(operation, location):
    def decorate(function):
        signature = inspect.signature(function)
        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            bound = signature.bind(*args, **kwargs); bound.apply_defaults()
            directory = Path(location(bound.arguments)) / 'audit'
            details = {}
            if operation == 'compromise': details['severity'] = 'critical'
            if 'serial' in bound.arguments: details['serial'] = str(bound.arguments['serial'])
            if 'args' in bound.arguments:
                options = bound.arguments['args']
                for field in ('subject', 'template', 'client_ip'):
                    value = getattr(options, field, None)
                    if value is not None: details[field] = value
            append(directory, operation, 'started', **details)
            try:
                result = function(*args, **kwargs)
            except Exception as error:
                append(directory, operation, 'failed', error_type=type(error).__name__, **details)
                raise
            if operation in ('ca_init', 'issue_intermediate', 'issue'):
                try:
                    from cryptography import x509
                    cert = x509.load_pem_x509_certificate(Path(result).read_bytes())
                    details.update(serial=format(cert.serial_number, 'X'), subject=cert.subject.rfc4514_string())
                except (OSError, ValueError): pass
            if operation == 'compromise': details['serial'] = str(result)
            append(directory, operation, 'success', **details)
            return result
        return wrapper
    return decorate
