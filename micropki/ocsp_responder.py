"""HTTP-транспорт OCSP."""
import logging
import math
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.x509 import ocsp as protocol
from . import ocsp
from .ratelimit import RateLimiter

def make_server(host, port, db_path, ca, cert, key, ttl=60, encoding=protocol.OCSPResponderEncoding.HASH, rate_limit=0, rate_burst=10):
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
            logging.info('[OCSP HTTP] %s %s', self.client_address[0], fmt % args)

        def do_POST(self):
            started = time.monotonic()
            try:
                if self.path not in ('/', '/ocsp') or self.headers.get_content_type() != 'application/ocsp-request':
                    self.send_error(400, 'Invalid OCSP request'); return
                length = int(self.headers.get('Content-Length', '0'))
                if length <= 0 or length > 1024 * 1024:
                    self.send_error(400, 'Invalid request length'); return
                data = self.rfile.read(length)
                response, status, serial = ocsp.respond(data, ca, cert, key, db_path, ttl, encoding)
            except (ValueError, TypeError):
                logging.warning('Некорректный OCSP-запрос от %s', self.client_address[0])
                response = ocsp.error_response(protocol.OCSPResponseStatus.MALFORMED_REQUEST)
                status, serial = 'malformedRequest', None
            except Exception:
                logging.exception('Ошибка OCSP-ответчика')
                response = ocsp.error_response(protocol.OCSPResponseStatus.INTERNAL_ERROR)
                status, serial = 'internalError', None
            serial_text = ','.join(format(value, 'X') for value in serial) if isinstance(serial, list) else (format(serial, 'X') if serial is not None else '-')
            logging.info('OCSP клиент=%s serial=%s статус=%s время=%.1fмс', self.client_address[0], serial_text, status, (time.monotonic()-started)*1000)
            self.send_response(200)
            self.send_header('Content-Type', 'application/ocsp-response')
            self.send_header('Content-Length', str(len(response)))
            self.end_headers(); self.wfile.write(response)
    return ThreadingHTTPServer((host, port), Handler)
