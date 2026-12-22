import json
import subprocess
import sys
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from micropki import audit, database
from micropki.repository import make_server
from test_sprint2 import chain, call
from test_sprint3 import fetch
from test_sprint5 import responder
from micropki.ocsp_responder import make_server as make_ocsp
from cryptography.x509 import ocsp

def invoke(*args):
    return subprocess.run([sys.executable,'-m','micropki',*map(str,args)],capture_output=True,text=True)

def test_policy_audit_compromise(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'; logfile = root/'audit/audit.log'; chainfile = root/'audit/chain.dat'
    common = ['issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--key-type','ecc','--subject','CN=Test','--db-path',db]
    for args in [('--template','server','--san','dns:*.example.com'), ('--template','server','--san','dns:example.com','--validity-days','366'), ('--template','client','--san','dns:example.com'), ('--template','code_signing','--san','email:x@example.com')]:
        assert call(*common,*args,'--out-dir',tmp_path/'invalid').returncode != 0
    result = call(*common,'--template','server','--san','dns:example.com','--out-dir',tmp_path/'valid')
    assert result.returncode == 0, result.stderr
    certfile = next((tmp_path/'valid').glob('*.cert.pem'))
    keyfile = next((tmp_path/'valid').glob('*.key.pem'))
    cert = x509.load_pem_x509_certificate(certfile.read_bytes()); serial = format(cert.serial_number,'X')
    assert serial in (root/'audit/ct.log').read_text(encoding='utf-8')
    assert invoke('audit','ct-verify','--cert',certfile,'--ct-log',root/'audit/ct.log').returncode == 0
    assert invoke('audit','verify','--log-file',logfile,'--chain-file',chainfile).returncode == 0
    query = invoke('audit','query','--log-file',logfile,'--chain-file',chainfile,'--verify','--operation','issue','--format','json')
    entries = json.loads(query.stdout)
    assert query.returncode == 0 and any(item['status'] == 'failure' for item in entries)
    assert all({'timestamp','status','message','metadata','integrity'} <= set(item) for item in entries)
    emergency = root/'crl/intermediate.crl.pem'
    result = call('compromise','--cert',certfile,'--db-path',db,'--force','--crl',emergency,'--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password)
    assert result.returncode == 0, result.stderr
    assert database.get(db,serial)['status'] == 'revoked'
    assert x509.load_pem_x509_crl(emergency.read_bytes()).get_revoked_certificate_by_serial_number(cert.serial_number)
    key = serialization.load_pem_private_key(keyfile.read_bytes(),None)
    csr = (x509.CertificateSigningRequestBuilder().subject_name(cert.subject).add_extension(x509.SubjectAlternativeName([x509.DNSName('example.com')]),False).sign(key,hashes.SHA256()))
    csrfile = tmp_path/'same-key.csr'; csrfile.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    result = call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--template','server','--csr',csrfile,'--db-path',db,'--out-dir',tmp_path/'again')
    assert result.returncode != 0
    assert invoke('audit','verify','--log-file',logfile,'--chain-file',chainfile).returncode == 0
    text = logfile.read_text(encoding='utf-8'); logfile.write_text(text.replace('ca_init','ca_xnit',1),encoding='utf-8')
    assert invoke('audit','verify','--log-file',logfile,'--chain-file',chainfile).returncode != 0

def test_weak_csr_and_intermediate_policy(chain, tmp_path):
    root, password = chain
    key = rsa.generate_private_key(public_exponent=65537,key_size=1024)
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'weak')])).add_extension(x509.SubjectAlternativeName([x509.DNSName('example.com')]),False).sign(key,hashes.SHA256()))
    path = tmp_path/'weak.csr'; path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    result = call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--template','server','--csr',path,'--out-dir',tmp_path/'invalid')
    assert result.returncode != 0
    result = call('issue-intermediate','--root-cert',root/'certs/ca.cert.pem','--root-key',root/'private/ca.key.pem','--root-pass-file',password,'--subject','CN=Bad','--key-type','ecc','--passphrase-file',password,'--pathlen','1','--out-dir',root)
    assert result.returncode != 0
    entries = audit.query(root/'audit/audit.log', operation='issue')
    assert any(entry['status'] == 'failure' for entry in entries)

def test_rate_limit(chain):
    root, _ = chain
    server = make_server('127.0.0.1',0,root/'micropki.db',root/'certs',rate_limit=1,rate_burst=2)
    thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        results = [fetch(f'http://127.0.0.1:{server.server_port}/ca/root')[0] for _ in range(5)]
        assert results[:2] == [200,200] and 429 in results[2:]
    finally:
        server.shutdown(); server.server_close(); thread.join()

def test_ocsp_rate_limit(responder):
    root, ca, cert, key, leaf, _, _ = responder
    server = make_ocsp('127.0.0.1',0,root/'micropki.db',ca,cert,key,rate_limit=1,rate_burst=2)
    thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    request = ocsp.OCSPRequestBuilder().add_certificate(leaf,ca,hashes.SHA256()).build().public_bytes(serialization.Encoding.DER)
    try:
        codes = []
        for _ in range(5):
            http = Request(f'http://127.0.0.1:{server.server_port}/ocsp',data=request,headers={'Content-Type':'application/ocsp-request'})
            try:
                with urlopen(http,timeout=5) as response: codes.append(response.status)
            except HTTPError as error:
                codes.append(error.code)
                if error.code == 429: assert error.headers.get('Retry-After')
        assert codes[:2] == [200,200] and 429 in codes[2:]
    finally:
        server.shutdown(); server.server_close(); thread.join()

def test_audit_detects_deleted_record(tmp_path):
    directory = tmp_path/'audit'
    for index in range(3): audit.append(directory,'sample','success',serial=str(index))
    logfile = directory/'audit.log'; lines = logfile.read_text(encoding='utf-8').splitlines()
    logfile.write_text(lines[0]+'\n'+lines[2]+'\n',encoding='utf-8')
    try: audit.verify(logfile,directory/'chain.dat')
    except ValueError: pass
    else: raise AssertionError('Удаление записи не обнаружено')

def test_missing_audit_log_cannot_reset_chain(tmp_path):
    directory = tmp_path/'audit'
    audit.append(directory, 'sample', 'success')
    (directory/'audit.log').unlink()
    try: audit.append(directory, 'sample', 'success')
    except ValueError: pass
    else: raise AssertionError('Отсутствующий журнал должен обнаруживаться')
