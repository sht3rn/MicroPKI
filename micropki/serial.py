"""Серийные номера сертификатов."""
import secrets

def normalize(value):
    if not value or any(c not in '0123456789abcdefABCDEF' for c in value):
        raise ValueError('Серийный номер должен быть шестнадцатеричным')
    number = int(value, 16)
    if number <= 0: raise ValueError('Серийный номер должен быть положительным')
    return format(number, 'X')

def generate(connection):
    while True:
        value = secrets.randbits(159)
        if value and connection.execute('SELECT 1 FROM certificates WHERE serial_hex=?', (format(value, 'X'),)).fetchone() is None:
            return value
