"""Демонстрация клиентских сценариев с временной PKI."""
import subprocess
import sys
from pathlib import Path

tests = Path(__file__).resolve().parents[1] / 'tests' / 'test_sprint6.py'
print('Демонстрация CSR, запроса сертификата, проверки цепочки, CRL и OCSP', flush=True)
subprocess.run([sys.executable, '-m', 'pytest', '-v', '-s', str(tests)], check=True)
