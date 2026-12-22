"""Отдельный нагрузочный тест 1000 выпусков и проверок."""
import os
import time
from types import SimpleNamespace
import pytest
from cryptography import x509
from micropki.ca import initialize
from micropki.issuance import issue_intermediate, issue_leaf
from micropki.database import list_certificates

@pytest.mark.skipif(os.environ.get('MICROPKI_PERF') != '1', reason='Укажите MICROPKI_PERF=1')
def test_issue_and_verify_1000(tmp_path):
    root = tmp_path/'pki'; password = tmp_path/'password'; password.write_bytes(b'demo-password')
    initialize('CN=Root','ecc',384,b'demo-password',root,3650)
    issuer_args = SimpleNamespace(root_cert=root/'certs/ca.cert.pem',root_key=root/'private/ca.key.pem',root_pass_file=password,subject='CN=Intermediate',key_type='ecc',key_size=384,passphrase_file=password,out_dir=root,validity_days=1825,pathlen=0,log_file=None,db_path=None)
    issue_intermediate(issuer_args)
    ca_cert = root/'certs/intermediate.cert.pem'
    args = SimpleNamespace(ca_cert=ca_cert,ca_key=root/'private/intermediate.key.pem',ca_pass_file=password,subject='',csr=None,template='server',san=['dns:localhost'],key_type='ecc',validity_days=365,out_dir=root/'issued',db_path=None,log_file=None)
    begin = time.perf_counter()
    for i in range(1000):
        args.subject = f'CN=bench-{i}'
        issue_leaf(args)
    issue_time = time.perf_counter()-begin
    issuer = x509.load_pem_x509_certificate(ca_cert.read_bytes())
    files = list((root/'issued').glob('*.cert.pem'))
    assert len(files) == 1000
    begin = time.perf_counter()
    for file in files:
        cert = x509.load_pem_x509_certificate(file.read_bytes())
        cert.verify_directly_issued_by(issuer)
    verify_time = time.perf_counter()-begin
    assert len(list_certificates(root/'micropki.db')) == 1002
    print(f'\nВыпуск и запись 1000 сертификатов: {issue_time:.2f} с, {1000/issue_time:.2f} серт./с')
    print(f'Проверка подписей 1000 сертификатов: {verify_time:.2f} с, {1000/verify_time:.2f} серт./с')
