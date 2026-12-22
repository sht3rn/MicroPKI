from cryptography import x509
from test_sprint2 import chain, call
from test_sprint6 import invoke

def test_code_signing(chain, tmp_path):
    root, password = chain
    signer = tmp_path/'signer'
    result = call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--subject','CN=Signer','--template','code_signing','--key-type','ecc','--out-dir',signer)
    assert result.returncode == 0, result.stderr
    cert = next(signer.glob('*.cert.pem')); key = next(signer.glob('*.key.pem'))
    message = tmp_path/'script.py'; message.write_text('print(1)',encoding='utf-8'); signature = tmp_path/'script.sig'
    assert invoke('client','sign','--file',message,'--key',key,'--signature',signature).returncode == 0
    args = ['client','verify-signature','--file',message,'--signature',signature,'--cert',cert,'--trusted',root/'certs/ca.cert.pem','--untrusted',root/'certs/intermediate.cert.pem']
    assert invoke(*args).returncode == 0
    message.write_text('print(2)',encoding='utf-8')
    assert invoke(*args).returncode != 0

def test_bad_certificate_file(tmp_path):
    bad = tmp_path/'bad.pem'; bad.write_text('not a certificate')
    result = invoke('client','validate','--cert',bad,'--mode','chain')
    assert result.returncode != 0
