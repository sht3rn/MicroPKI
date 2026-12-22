"""Полностью автоматическая демонстрация учебной PKI."""
import http.client
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen
from cryptography import x509
from micropki import ocsp, ocsp_responder, repository

def run(*args, expect=0):
    print('>', ' '.join(map(str,args)), flush=True)
    result = subprocess.run([sys.executable,'-m','micropki',*map(str,args)], capture_output=True, text=True, encoding='utf-8', env={**os.environ, 'PYTHONUTF8':'1'})
    if result.stdout: print(result.stdout, end='', flush=True)
    if result.returncode != expect: raise RuntimeError(f'Команда завершилась с кодом {result.returncode}: {result.stderr}')
    return result

def issue(root, password, template, subject, out, *san):
    options = []
    for item in san: options.extend(['--san',item])
    command = 'issue-ocsp-cert' if template == 'ocsp' else 'issue-cert'
    template_args = [] if template == 'ocsp' else ['--template',template]
    run('ca',command,'--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--subject',subject,'--key-type','ecc','--out-dir',out,*template_args,*options)
    return next(out.glob('*.cert.pem')), next(out.glob('*.key.pem'))

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'MicroPKI TLS OK')
    def log_message(self, format, *args): pass

def connect(port, context):
    connection = http.client.HTTPSConnection('localhost',port,context=context,timeout=5)
    try:
        connection.request('GET','/')
        response = connection.getresponse()
        assert response.status == 200 and response.read() == b'MicroPKI TLS OK'
    finally: connection.close()

def start(server):
    thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    return server, thread

def main():
    with tempfile.TemporaryDirectory(prefix='micropki-final-') as temp:
        work = Path(temp); root = work/'pki'; db = root/'micropki.db'
        password = work/'secret.pass'; password.write_text('temporary-demo-password',encoding='ascii')
        servers = []
        try:
            run('db','init','--db-path',db)
            run('ca','init','--subject','CN=Demo Root','--key-type','ecc','--passphrase-file',password,'--out-dir',root)
            run('ca','issue-intermediate','--root-cert',root/'certs/ca.cert.pem','--root-key',root/'private/ca.key.pem','--root-pass-file',password,'--subject','CN=Demo Intermediate','--key-type','ecc','--passphrase-file',password,'--out-dir',root)
            server_cert, server_key = issue(root,password,'server','CN=localhost',work/'server','dns:localhost')
            issue(root,password,'client','CN=Client',work/'client','email:client@example.com')
            signer_cert, signer_key = issue(root,password,'code_signing','CN=Code Signer',work/'signer')
            ocsp_cert, ocsp_key = issue(root,password,'ocsp','CN=OCSP',work/'ocsp')
            for level in ('root','intermediate'):
                run('ca','gen-crl','--ca',level,'--out-dir',root,'--db-path',db,'--ca-pass-file',password)
            repo, repo_thread = start(repository.make_server('127.0.0.1',0,db,root/'certs')); servers.append((repo,repo_thread))
            with urlopen(f'http://127.0.0.1:{repo.server_port}/ca/root',timeout=5) as response:
                assert response.read() == (root/'certs/ca.cert.pem').read_bytes()
            ca, responder_cert, responder_key = ocsp.load_responder(root/'certs/intermediate.cert.pem',ocsp_cert,ocsp_key)
            ocsp_server, ocsp_thread = start(ocsp_responder.make_server('127.0.0.1',0,db,ca,responder_cert,responder_key)); servers.append((ocsp_server,ocsp_thread))
            ocsp_url = f'http://127.0.0.1:{ocsp_server.server_port}/ocsp'
            verify = ['client','validate','--cert',server_cert,'--trusted',root/'certs/ca.cert.pem','--untrusted',root/'certs/intermediate.cert.pem','--mode','full','--ocsp-url',ocsp_url,'--crl',root/'crl/root.crl.pem','--crl',root/'crl/intermediate.crl.pem']
            run(*verify)
            fullchain = work/'tls-chain.pem'; fullchain.write_bytes(server_cert.read_bytes()+(root/'certs/intermediate.cert.pem').read_bytes())
            tls = ThreadingHTTPServer(('127.0.0.1',0),Handler)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server_context.load_cert_chain(fullchain,server_key)
            tls.socket = server_context.wrap_socket(tls.socket,server_side=True)
            tls, tls_thread = start(tls); servers.append((tls,tls_thread))
            try: connect(tls.server_port,ssl.create_default_context())
            except ssl.SSLCertVerificationError: print('[OK] TLS без доверенного корня отклонён',flush=True)
            else: raise RuntimeError('TLS без доверенного корня ошибочно принят')
            trusted = ssl.create_default_context(cafile=str(root/'certs/ca.cert.pem')); connect(tls.server_port,trusted)
            print('[OK] TLS с доверенным корнем работает',flush=True)
            script = work/'sample.py'; script.write_text('print("hello")\n',encoding='utf-8'); signature = work/'sample.sig'
            run('client','sign','--file',script,'--key',signer_key,'--signature',signature)
            signature_verify = ['client','verify-signature','--file',script,'--signature',signature,'--cert',signer_cert,'--trusted',root/'certs/ca.cert.pem','--untrusted',root/'certs/intermediate.cert.pem']
            run(*signature_verify); script.write_text('print("modified")\n',encoding='utf-8'); run(*signature_verify,expect=1)
            print('[OK] Изменение подписанного файла обнаружено',flush=True)
            server_x509 = x509.load_pem_x509_certificate(server_cert.read_bytes())
            run('ca','revoke',format(server_x509.serial_number,'X'),'--reason','keyCompromise','--db-path',db)
            run('ca','gen-crl','--ca','intermediate','--out-dir',root,'--db-path',db,'--ca-pass-file',password)
            run(*verify,expect=1)
            trust_and_crl = work/'trust-and-crl.pem'; trust_and_crl.write_bytes((root/'certs/ca.cert.pem').read_bytes()+(root/'crl/intermediate.crl.pem').read_bytes())
            revoked_context = ssl.create_default_context(cafile=str(trust_and_crl)); revoked_context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
            try: connect(tls.server_port,revoked_context)
            except ssl.SSLCertVerificationError as error:
                if 'revoked' not in str(error).lower(): raise
                print('[OK] TLS с проверкой CRL отклонил отозванный сертификат',flush=True)
            else: raise RuntimeError('Отозванный сертификат ошибочно принят')
            run('ca','issue-cert','--ca-cert',root/'certs/intermediate.cert.pem','--ca-key',root/'private/intermediate.key.pem','--ca-pass-file',password,'--subject','CN=Denied','--key-type','ecc','--template','server','--san','dns:*.example.com','--out-dir',work/'denied',expect=1)
            print('[OK] Запрещённый wildcard отклонён политикой',flush=True)
            run('audit','verify','--log-file',root/'audit/audit.log','--chain-file',root/'audit/chain.dat')
            print('[OK] Итоговая демонстрация завершена',flush=True)
        finally:
            for server, thread in reversed(servers): server.shutdown(); server.server_close(); thread.join(timeout=5)

if __name__ == '__main__': main()
