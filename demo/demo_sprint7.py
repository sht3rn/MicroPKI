"""Демонстрация политик, аудита, компрометации и ограничений запросов."""
import subprocess
import sys
from pathlib import Path

tests = Path(__file__).resolve().parents[1]/'tests'/'test_sprint7.py'
print('Спринт 7: политики выпуска, аудит, CT, компрометация, ограничения запросов', flush=True)
subprocess.run([sys.executable,'-m','pytest','-v','-s',str(tests)],check=True)
