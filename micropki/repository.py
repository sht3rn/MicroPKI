"""HTTP-репозиторий сертификатов."""
import logging
import math
import sqlite3
import json
import tempfile
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from .database import get
from .ratelimit import RateLimiter

def make_server(host, port, db_path, cert_dir, ca_cert=None, ca_key=None, ca_pass_file=None, rate_limit=0, rate_burst=10):
    limiter = RateLimiter(rate_limit, rate_burst)
    class Handler(BaseHTTPRequestHandler):
        def handle_one_request(self):
            if not limiter.allow(self.client_address[0]):
                self.raw_requestline = self.rfile.readline(65537)
                if not self.raw_requestline or not self.parse_request(): return
                self.send_response(429); self.send_header('Retry-After', str(max(1, math.ceil(1 / limiter.rate)))); self.send_header('Content-Length', '0'); self.end_headers()
                logging.warning('Превышен лимит запросов: %s', self.client_address[0])
                return
            return super().handle_one_request()
        def log_message(self, fmt, *args):
            logging.info('[HTTP] %s %s', self.client_address[0], fmt % args)

        def respond(self, code, data, content_type='text/plain; charset=utf-8'):
            self.send_response(code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                if path.startswith('/certificate/'):
                    row = get(db_path, path[len('/certificate/'):])
                    if row is None: return self.respond(404, b'Certificate not found')
                    return self.respond(200, row['cert_pem'].encode('ascii'), 'application/x-pem-file')
                if path in ('/ca/root', '/ca/intermediate'):
                    name = 'ca.cert.pem' if path.endswith('/root') else 'intermediate.cert.pem'
                    file = Path(cert_dir) / name
                    if not file.is_file(): return self.respond(404, b'CA certificate not found')
                    return self.respond(200, file.read_bytes(), 'application/x-pem-file')
                if path == '/crl':
                    params = parse_qs(urlsplit(self.path).query)
                    level = params.get('ca', ['intermediate'])[0]
                    if level not in ('root', 'intermediate'): return self.respond(400, b'Invalid CA')
                    file = Path(cert_dir).parent / 'crl' / (level + '.crl.pem')
                    if not file.is_file(): return self.respond(404, b'CRL not found')
                    return self.respond(200, file.read_bytes(), 'application/pkix-crl')
                return self.respond(404, b'Not found')
            except ValueError as error:
                return self.respond(400, str(error).encode('utf-8'))
            except (sqlite3.Error, OSError):
                logging.exception('Ошибка репозитория')
                return self.respond(500, b'Internal server error')

        def do_POST(self):
            if self.path != '/request-cert': return self.respond(405, b'Method not allowed')
            if not all((ca_cert, ca_key, ca_pass_file)): return self.respond(503, b'CA issuance not configured')
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if length <= 0 or length > 1024*1024: raise ValueError('Invalid request length')
                body = json.loads(self.rfile.read(length))
                template = body['template']
                if template not in ('server', 'client', 'code_signing'): raise ValueError('Invalid template')
                from .issuance import issue_leaf
                with tempfile.TemporaryDirectory(prefix='micropki-csr-') as temp:
                    csr = Path(temp)/'request.pem'
                    csr.write_text(body['csr'], encoding='ascii')
                    args = SimpleNamespace(ca_cert=ca_cert, ca_key=ca_key, ca_pass_file=ca_pass_file, csr=str(csr), subject=None, template=template, san=[], key_type='rsa', validity_days=365, out_dir=cert_dir, db_path=db_path, log_file=None, client_ip=self.client_address[0])
                    output = issue_leaf(args)
                    data = output.read_bytes()
                logging.info('Выпуск через API, IP=%s', self.client_address[0])
                return self.respond(201, data, 'application/x-pem-file')
            except (ValueError, KeyError, TypeError, UnicodeError) as error:
                logging.warning('Неверный запрос на выпуск: %s', error)
                return self.respond(400, str(error).encode('utf-8'))
            except (OSError, sqlite3.Error):
                logging.exception('Ошибка выпуска через API')
                return self.respond(500, b'Internal server error')
        def do_PUT(self): self.respond(405, b'Method not allowed')
        def do_DELETE(self): self.respond(405, b'Method not allowed')
        def do_PATCH(self): self.respond(405, b'Method not allowed')

    return ThreadingHTTPServer((host, port), Handler)
