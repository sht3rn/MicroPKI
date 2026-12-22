import subprocess
import sys
import threading
from pathlib import Path
import base64
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from micropki.repository import make_server
from micropki.ocsp_responder import make_server as make_ocsp
from micropki.ocsp import load_responder
from test_sprint2 import chain, call

def invoke(*args):
    return subprocess.run([sys.executable, '-m', 'micropki', *map(str,args)], capture_output=True, text=True)

def test_csr_enrollment_chain_crl(chain, tmp_path):
    root, password = chain
    key, csr, cert = tmp_path/'key.pem', tmp_path/'req.pem', tmp_path/'cert.pem'
    created = invoke('client', 'gen-csr', '--subject', 'CN=localhost', '--key-type', 'ecc', '--san', 'dns:localhost', '--out-key', key, '--out-csr', csr)
    assert created.returncode == 0, created.stderr
    request = x509.load_pem_x509_csr(csr.read_bytes())
    assert request.is_signature_valid
    private = serialization.load_pem_private_key(key.read_bytes(), None)
    assert private.public_key().public_numbers() == request.public_key().public_numbers()
    server = make_server('127.0.0.1', 0, root/'micropki.db', root/'certs', root/'certs/intermediate.cert.pem', root/'private/intermediate.key.pem', password)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        result = invoke('client', 'request-cert', '--csr', csr, '--template', 'server', '--ca-url', f'http://127.0.0.1:{server.server_port}', '--out-cert', cert)
        assert result.returncode == 0, result.stderr
    finally:
        server.shutdown(); server.server_close(); thread.join()
    leaf = x509.load_pem_x509_certificate(cert.read_bytes())
    assert leaf.subject == request.subject
    assert leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value == request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    base = ['client','validate','--cert',cert,'--trusted',root/'certs/ca.cert.pem','--mode','chain']
    assert invoke(*base).returncode != 0
    assert invoke(*base,'--untrusted',root/'certs/intermediate.cert.pem').returncode == 0
    assert invoke(*base,'--untrusted',root/'certs/intermediate.cert.pem','--validation-time','2100-01-01T00:00:00Z').returncode != 0
    assert call('revoke', format(leaf.serial_number,'X'), '--reason', 'keyCompromise', '--db-path', root/'micropki.db').returncode == 0
    assert call('gen-crl', '--ca', 'intermediate', '--out-dir', root, '--db-path', root/'micropki.db', '--ca-pass-file', password).returncode == 0
    status = invoke('client','check-status','--cert',cert,'--ca-cert',root/'certs/intermediate.cert.pem','--crl',root/'crl/intermediate.crl.pem','--ocsp-url','http://127.0.0.1:1/ocsp')
    assert status.returncode != 0 and 'revoked' in status.stdout

def test_ocsp_client(chain, tmp_path):
    root, password = chain
    common = ['--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password]
    output = tmp_path/'ocsp'
    assert call('issue-ocsp-cert',*common,'--subject','CN=OCSP','--key-type','ecc','--out-dir',output).returncode == 0
    leafdir = tmp_path/'leaf'
    assert call('issue-cert',*common,'--subject','CN=Leaf','--template','server','--san','dns:localhost','--key-type','ecc','--out-dir',leafdir).returncode == 0
    leafpath = next(leafdir.glob('*.cert.pem'))
    leaf = x509.load_pem_x509_certificate(leafpath.read_bytes())
    ca, cert, key = load_responder(root/'certs/intermediate.cert.pem',next(output.glob('*.cert.pem')),next(output.glob('*.key.pem')))
    server = make_ocsp('127.0.0.1',0,root/'micropki.db',ca,cert,key)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        args = ['client','check-status','--cert',leafpath,'--ca-cert',root/'certs/intermediate.cert.pem','--ocsp-url',f'http://127.0.0.1:{server.server_port}/ocsp']
        good = invoke(*args)
        assert good.returncode == 0 and 'good' in good.stdout, good.stderr
        assert call('revoke',format(leaf.serial_number,'X'),'--db-path',root/'micropki.db').returncode == 0
        revoked = invoke(*args)
        assert revoked.returncode != 0 and 'revoked' in revoked.stdout, revoked.stderr
    finally:
        server.shutdown(); server.server_close(); thread.join()

def test_invalid_csr_rejected(chain, tmp_path):
    root, password = chain
    key, csr = tmp_path/'key.pem', tmp_path/'req.pem'
    assert invoke('client','gen-csr','--subject','CN=invalid','--key-type','ecc','--san','dns:localhost','--out-key',key,'--out-csr',csr).returncode == 0
    req = x509.load_pem_x509_csr(csr.read_bytes())
    data = bytearray(req.public_bytes(serialization.Encoding.DER)); data[-1] ^= 1
    csr.write_bytes(b'-----BEGIN CERTIFICATE REQUEST-----\n' + base64.encodebytes(data) + b'-----END CERTIFICATE REQUEST-----\n')
    out = tmp_path/'rejected'
    result = call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--template','server','--csr',csr,'--out-dir',out)
    assert result.returncode != 0
    assert not out.exists() or not list(out.glob('*.cert.pem'))

def test_ca_csr_rejected(chain, tmp_path):
    root, password = chain
    key, csr = tmp_path/'key.pem', tmp_path/'req.pem'
    assert invoke('client','gen-csr','--subject','CN=invalid','--key-type','ecc','--out-key',key,'--out-csr',csr).returncode == 0
    private = serialization.load_pem_private_key(key.read_bytes(), None)
    name = x509.load_pem_x509_csr(csr.read_bytes()).subject
    request = (x509.CertificateSigningRequestBuilder().subject_name(name)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), False)
        .sign(private, hashes.SHA256()))
    csr.write_bytes(request.public_bytes(serialization.Encoding.PEM))
    result = call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--template','server','--csr',csr,'--out-dir',tmp_path/'rejected')
    assert result.returncode != 0

def test_full_chain_revocation(chain, tmp_path):
    root, password = chain
    common = ['--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password]
    output = tmp_path/'leaf'
    assert call('issue-cert',*common,'--subject','CN=Leaf','--template','server','--san','dns:localhost','--key-type','ecc','--out-dir',output).returncode == 0
    leaf = next(output.glob('*.cert.pem'))
    for ca in ('root', 'intermediate'):
        result = call('gen-crl','--ca',ca,'--out-dir',root,'--db-path',root/'micropki.db','--ca-pass-file',password)
        assert result.returncode == 0, result.stderr
    args = ['client','validate','--cert',leaf,'--trusted',root/'certs/ca.cert.pem','--untrusted',root/'certs/intermediate.cert.pem','--mode','full']
    intermediate_crl = root/'crl/intermediate.crl.pem'
    root_crl = root/'crl/root.crl.pem'
    good = invoke(*args,'--crl',intermediate_crl,'--crl',root_crl)
    assert good.returncode == 0, good.stderr + good.stdout
    assert good.stdout.count('"status": "good"') == 2
    missing = invoke(*args,'--crl',intermediate_crl)
    assert missing.returncode != 0 and '"status": "unknown"' in missing.stdout
    intermediate = x509.load_pem_x509_certificate((root/'certs/intermediate.cert.pem').read_bytes())
    assert call('revoke',format(intermediate.serial_number,'X'),'--reason','cACompromise','--db-path',root/'micropki.db').returncode == 0
    assert call('gen-crl','--ca','root','--out-dir',root,'--db-path',root/'micropki.db','--ca-pass-file',password).returncode == 0
    revoked = invoke(*args,'--crl',intermediate_crl,'--crl',root_crl)
    assert revoked.returncode != 0 and '"status": "revoked"' in revoked.stdout and 'CN=Intermediate' in revoked.stdout
    assert '"status": "good"' in revoked.stdout

def test_two_intermediate_cas(tmp_path):
    # Внешняя тестовая цепочка с pathLen=1 проверяет валидатор. Политика нашего УЦ запрещает её выпуск.
    from micropki import database, serial
    from micropki.issuance import make_key, algorithm, build_certificate
    from micropki.crypto_utils import parse_dn, save_private_key
    password = tmp_path/'pass'; password.write_text('password')
    root, first, second = tmp_path/'root', tmp_path/'first', tmp_path/'second'
    db = root/'micropki.db'
    assert call('init','--subject','CN=Root','--key-type','ecc','--passphrase-file',password,'--out-dir',root).returncode == 0
    def issue(parent_cert, parent_key, subject, output, pathlen, days):
        issuer = x509.load_pem_x509_certificate(parent_cert.read_bytes())
        issuer_key = serialization.load_pem_private_key(parent_key.read_bytes(), b'password')
        key = make_key('ecc', intermediate=True)
        csr = x509.CertificateSigningRequestBuilder().subject_name(parse_dn(subject)).sign(key, algorithm(key))
        database.init_db(db)
        connection = database.connect(db)
        try:
            cert = build_certificate(csr, issuer, issuer_key, days, True, pathlen, serial_number=serial.generate(connection))
            database.insert(connection, cert); connection.commit()
        finally: connection.close()
        (output/'certs').mkdir(parents=True); (output/'private').mkdir()
        (output/'certs/intermediate.cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        save_private_key(output/'private/intermediate.key.pem', key, b'password')
    issue(root/'certs/ca.cert.pem',root/'private/ca.key.pem','CN=First',first,1,1800)
    issue(first/'certs/intermediate.cert.pem',first/'private/intermediate.key.pem','CN=Second',second,0,1500)
    leafdir = tmp_path/'leaf'
    assert call('issue-cert','--ca-cert',second/'certs/intermediate.cert.pem','--ca-key',second/'private/intermediate.key.pem','--ca-pass-file',password,'--subject','CN=Leaf','--template','server','--san','dns:localhost','--key-type','ecc','--out-dir',leafdir,'--db-path',db).returncode == 0
    files = []
    for name, ca_cert, ca_key in [('root',root/'certs/ca.cert.pem',root/'private/ca.key.pem'), ('first',first/'certs/intermediate.cert.pem',first/'private/intermediate.key.pem'), ('second',second/'certs/intermediate.cert.pem',second/'private/intermediate.key.pem')]:
        output = tmp_path/(name+'.crl.pem'); files.append(output)
        result = call('gen-crl','--ca',ca_cert,'--ca-key',ca_key,'--ca-pass-file',password,'--db-path',db,'--out-file',output)
        assert result.returncode == 0, result.stderr
    leaf = next(leafdir.glob('*.cert.pem'))
    args = ['client','validate','--cert',leaf,'--trusted',root/'certs/ca.cert.pem','--untrusted',first/'certs/intermediate.cert.pem','--untrusted',second/'certs/intermediate.cert.pem','--mode','full']
    for path in files: args.extend(['--crl',path])
    good = invoke(*args)
    assert good.returncode == 0 and good.stdout.count('"status": "good"') == 3, good.stderr + good.stdout
    issuer = x509.load_pem_x509_certificate((first/'certs/intermediate.cert.pem').read_bytes())
    assert call('revoke',format(issuer.serial_number,'X'),'--db-path',db).returncode == 0
    assert call('gen-crl','--ca',root/'certs/ca.cert.pem','--ca-key',root/'private/ca.key.pem','--ca-pass-file',password,'--db-path',db,'--out-file',files[0]).returncode == 0
    revoked = invoke(*args)
    assert revoked.returncode != 0 and '"status": "revoked"' in revoked.stdout and 'CN=First' in revoked.stdout

def test_full_chain_two_ocsp_responders(chain, tmp_path):
    root, password = chain
    db = root/'micropki.db'
    leafdir = tmp_path/'leaf'
    assert call('issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--subject','CN=Leaf','--template','server','--san','dns:localhost','--key-type','ecc','--out-dir',leafdir).returncode == 0
    servers, threads, urls = [], [], []
    try:
        for name, ca_path, key_path in [('root',root/'certs/ca.cert.pem',root/'private/ca.key.pem'), ('intermediate',root/'certs/intermediate.cert.pem',root/'private/intermediate.key.pem')]:
            out = tmp_path/('ocsp-'+name)
            result = call('issue-ocsp-cert','--ca-cert',ca_path,'--ca-key',key_path,'--ca-pass-file',password,'--subject','CN=OCSP-'+name,'--key-type','ecc','--out-dir',out,'--db-path',db)
            assert result.returncode == 0, result.stderr
            ca, responder_cert, key = load_responder(ca_path,next(out.glob('*.cert.pem')),next(out.glob('*.key.pem')))
            server = make_ocsp('127.0.0.1',0,db,ca,responder_cert,key)
            thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
            servers.append(server); threads.append(thread); urls.append(f'http://127.0.0.1:{server.server_port}/ocsp')
        args = ['client','validate','--cert',next(leafdir.glob('*.cert.pem')),'--trusted',root/'certs/ca.cert.pem','--untrusted',root/'certs/intermediate.cert.pem','--mode','full','--ocsp-url',urls[0],'--ocsp-url',urls[1]]
        good = invoke(*args)
        assert good.returncode == 0 and good.stdout.count('"status": "good"') == 2, good.stderr + good.stdout
        intermediate = x509.load_pem_x509_certificate((root/'certs/intermediate.cert.pem').read_bytes())
        assert call('revoke',format(intermediate.serial_number,'X'),'--db-path',db).returncode == 0
        revoked = invoke(*args)
        assert revoked.returncode != 0 and 'CN=Intermediate' in revoked.stdout and '"status": "revoked"' in revoked.stdout
    finally:
        for server in servers: server.shutdown(); server.server_close()
        for thread in threads: thread.join()
