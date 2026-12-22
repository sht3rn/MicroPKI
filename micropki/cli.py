"""Командная строка MicroPKI."""
import argparse
import logging
import sys
import csv
import json
import sqlite3
from pathlib import Path
from .ca import initialize
from .issuance import issue_intermediate, issue_leaf
from . import database, repository, crl, revocation, ocsp, ocsp_responder
from . import client, validation, revocation_check, audit, compromise, code_signing
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from cryptography.x509 import ocsp as ocsp_protocol

def main(argv=None):
    parser = argparse.ArgumentParser(prog='micropki')
    groups = parser.add_subparsers(dest='group', required=True)
    ca = groups.add_parser('ca')
    sub = ca.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init')
    init.add_argument('--subject', required=True, action='append')
    init.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    init.add_argument('--key-size', type=int)
    init.add_argument('--passphrase-file', required=True)
    init.add_argument('--out-dir', default='./pki')
    init.add_argument('--validity-days', type=int, default=3650)
    init.add_argument('--log-file')
    intermediate = sub.add_parser('issue-intermediate')
    for name in ('root-cert', 'root-key', 'root-pass-file', 'subject', 'passphrase-file'):
        intermediate.add_argument('--' + name, required=True)
    intermediate.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    intermediate.add_argument('--key-size', type=int)
    intermediate.add_argument('--out-dir', default='./pki')
    intermediate.add_argument('--validity-days', type=int, default=1825)
    intermediate.add_argument('--pathlen', type=int, default=0)
    intermediate.add_argument('--log-file')
    intermediate.add_argument('--db-path')
    leaf = sub.add_parser('issue-cert')
    for name in ('ca-cert', 'ca-key', 'ca-pass-file'):
        leaf.add_argument('--' + name, required=True)
    leaf.add_argument('--subject')
    leaf.add_argument('--csr')
    leaf.add_argument('--template', choices=['server', 'client', 'code_signing'], required=True)
    leaf.add_argument('--san', action='append', default=[])
    leaf.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    leaf.add_argument('--out-dir', default='./pki/certs')
    leaf.add_argument('--validity-days', type=int, default=365)
    leaf.add_argument('--log-file')
    leaf.add_argument('--db-path')
    ocsp_cert = sub.add_parser('issue-ocsp-cert')
    for name in ('ca-cert', 'ca-key', 'ca-pass-file', 'subject'):
        ocsp_cert.add_argument('--' + name, required=True)
    ocsp_cert.add_argument('--san', action='append', default=[])
    ocsp_cert.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    ocsp_cert.add_argument('--key-size', type=int)
    ocsp_cert.add_argument('--out-dir', default='./pki/certs')
    ocsp_cert.add_argument('--validity-days', type=int, default=365)
    ocsp_cert.add_argument('--db-path')
    ocsp_cert.add_argument('--log-file')
    ocsp_cert.set_defaults(template='ocsp')
    listing = sub.add_parser('list-certs')
    listing.add_argument('--db-path', default='./pki/micropki.db')
    listing.add_argument('--status', choices=['valid', 'revoked', 'expired'])
    listing.add_argument('--format', choices=['table', 'json', 'csv'], default='table')
    listing.add_argument('--issuer')
    listing.add_argument('--from-date')
    listing.add_argument('--to-date')
    listing.add_argument('--log-file')
    show = sub.add_parser('show-cert')
    show.add_argument('serial')
    show.add_argument('--db-path', default='./pki/micropki.db')
    show.add_argument('--format', choices=['pem'], default='pem')
    show.add_argument('--log-file')
    revoke = sub.add_parser('revoke')
    revoke.add_argument('serial')
    revoke.add_argument('--reason', default='unspecified')
    revoke.add_argument('--db-path', default='./pki/micropki.db')
    revoke.add_argument('--crl')
    revoke.add_argument('--ca-cert')
    revoke.add_argument('--ca-key')
    revoke.add_argument('--ca-pass-file')
    revoke.add_argument('--force', action='store_true')
    revoke.add_argument('--log-file')
    compromised = sub.add_parser('compromise')
    compromised.add_argument('--cert', required=True)
    compromised.add_argument('--reason', default='keyCompromise')
    compromised.add_argument('--db-path', default='./pki/micropki.db')
    compromised.add_argument('--force', action='store_true')
    compromised.add_argument('--log-file')
    compromised.add_argument('--ca-cert')
    compromised.add_argument('--ca-key')
    compromised.add_argument('--ca-pass-file')
    compromised.add_argument('--crl')
    gen = sub.add_parser('gen-crl')
    gen.add_argument('--ca', required=True)
    gen.add_argument('--ca-key')
    gen.add_argument('--ca-pass-file', required=True)
    gen.add_argument('--db-path', default='./pki/micropki.db')
    gen.add_argument('--out-dir', default='./pki')
    gen.add_argument('--out-file')
    gen.add_argument('--next-update', type=int, default=7)
    gen.add_argument('--log-file')
    db = groups.add_parser('db').add_subparsers(dest='command', required=True)
    db_init = db.add_parser('init')
    db_init.add_argument('--db-path', default='./pki/micropki.db')
    db_init.add_argument('--log-file')
    repo = groups.add_parser('repo').add_subparsers(dest='command', required=True)
    serve = repo.add_parser('serve')
    serve.add_argument('--host', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=8080)
    serve.add_argument('--db-path', default='./pki/micropki.db')
    serve.add_argument('--cert-dir', default='./pki/certs')
    serve.add_argument('--log-file')
    serve.add_argument('--ca-cert')
    serve.add_argument('--ca-key')
    serve.add_argument('--ca-pass-file')
    serve.add_argument('--rate-limit', type=float, default=0)
    serve.add_argument('--rate-burst', type=int, default=10)
    clients = groups.add_parser('client').add_subparsers(dest='command', required=True)
    gen_csr = clients.add_parser('gen-csr')
    gen_csr.add_argument('--subject', required=True)
    gen_csr.add_argument('--key-type', choices=['rsa','ecc'], default='rsa')
    gen_csr.add_argument('--key-size', type=int)
    gen_csr.add_argument('--san', action='append', default=[])
    gen_csr.add_argument('--out-key', default='./key.pem')
    gen_csr.add_argument('--out-csr', default='./request.csr.pem')
    gen_csr.add_argument('--log-file')
    req = clients.add_parser('request-cert')
    req.add_argument('--csr', required=True)
    req.add_argument('--template', choices=['server','client','code_signing'], required=True)
    req.add_argument('--ca-url', required=True)
    req.add_argument('--out-cert', default='./cert.pem')
    req.add_argument('--log-file')
    verify = clients.add_parser('validate')
    verify.add_argument('--cert', required=True)
    verify.add_argument('--untrusted', action='append', default=[])
    verify.add_argument('--trusted', default='./pki/certs/ca.cert.pem')
    verify.add_argument('--crl', action='append', default=[])
    verify.add_argument('--ocsp', action='store_true')
    verify.add_argument('--ocsp-url', action='append', default=[])
    verify.add_argument('--mode', choices=['chain','full'], default='full')
    verify.add_argument('--validation-time')
    verify.add_argument('--log-file')
    status = clients.add_parser('check-status')
    status.add_argument('--cert', required=True)
    status.add_argument('--ca-cert', required=True)
    status.add_argument('--crl')
    status.add_argument('--ocsp-url')
    status.add_argument('--log-file')
    sign = clients.add_parser('sign')
    sign.add_argument('--file', required=True)
    sign.add_argument('--key', required=True)
    sign.add_argument('--signature', required=True)
    sign.add_argument('--log-file')
    verify_signature = clients.add_parser('verify-signature')
    verify_signature.add_argument('--file', required=True)
    verify_signature.add_argument('--signature', required=True)
    verify_signature.add_argument('--cert', required=True)
    verify_signature.add_argument('--trusted', required=True)
    verify_signature.add_argument('--untrusted', action='append', default=[])
    verify_signature.add_argument('--log-file')
    ocsp_commands = groups.add_parser('ocsp').add_subparsers(dest='command', required=True)
    ocsp_serve = ocsp_commands.add_parser('serve')
    ocsp_serve.add_argument('--host', default='127.0.0.1')
    ocsp_serve.add_argument('--port', type=int, default=8081)
    ocsp_serve.add_argument('--db-path', default='./pki/micropki.db')
    for name in ('responder-cert', 'responder-key', 'ca-cert'):
        ocsp_serve.add_argument('--' + name, required=True)
    ocsp_serve.add_argument('--cache-ttl', type=int, default=60)
    ocsp_serve.add_argument('--responder-id', choices=['name', 'key'], default='key')
    ocsp_serve.add_argument('--log-file')
    ocsp_serve.add_argument('--rate-limit', type=float, default=0)
    ocsp_serve.add_argument('--rate-burst', type=int, default=10)
    audit_commands = groups.add_parser('audit').add_subparsers(dest='command', required=True)
    audit_verify = audit_commands.add_parser('verify')
    audit_verify.add_argument('--log-file', default='./pki/audit/audit.log')
    audit_verify.add_argument('--chain-file', default='./pki/audit/chain.dat')
    audit_query = audit_commands.add_parser('query')
    audit_query.add_argument('--log-file', default='./pki/audit/audit.log')
    audit_query.add_argument('--chain-file', default='./pki/audit/chain.dat')
    audit_query.add_argument('--from', dest='since')
    audit_query.add_argument('--to', dest='until')
    audit_query.add_argument('--level', choices=['INFO','WARNING','ERROR','AUDIT'])
    audit_query.add_argument('--operation')
    audit_query.add_argument('--serial')
    audit_query.add_argument('--format', choices=['table','json','csv'], default='table')
    audit_query.add_argument('--verify', action='store_true')
    audit_ct = audit_commands.add_parser('ct-verify')
    audit_ct.add_argument('--cert', required=True)
    audit_ct.add_argument('--ct-log', default='./pki/audit/ct.log')
    audit_ct.add_argument('--log-file')
    help_text = {
        'subject':'Отличительное имя субъекта', 'key_type':'Тип ключа RSA или ECC', 'key_size':'Размер ключа в битах',
        'passphrase_file':'Файл парольной фразы ключа', 'root_cert':'PEM корневого УЦ', 'root_key':'Закрытый ключ корневого УЦ',
        'root_pass_file':'Файл парольной фразы корневого УЦ', 'ca_cert':'PEM сертификата издателя', 'ca_key':'Закрытый ключ издателя',
        'ca_pass_file':'Файл парольной фразы издателя', 'out_dir':'Каталог выходных файлов', 'validity_days':'Срок действия в днях',
        'pathlen':'Ограничение длины пути', 'log_file':'Файл журнала', 'db_path':'Путь к SQLite', 'template':'Профиль сертификата',
        'csr':'Путь к CSR в PEM', 'san':'Альтернативное имя типа dns, ip, email или uri, можно повторять', 'serial':'Серийный номер в hex',
        'status':'Фильтр статуса', 'format':'Формат вывода', 'issuer':'Фильтр имени издателя', 'from_date':'Начало диапазона дат',
        'to_date':'Конец диапазона дат', 'reason':'Причина отзыва', 'crl':'Путь или URL списка отзыва', 'force':'Выполнить без подтверждения',
        'ca':'УЦ root, intermediate или путь к сертификату', 'out_file':'Путь выходного файла CRL', 'next_update':'Срок актуальности CRL в днях',
        'host':'Адрес привязки сервера', 'port':'Порт сервера', 'cert_dir':'Каталог сертификатов', 'rate_limit':'Максимальное число запросов в секунду на IP, 0 отключает',
        'rate_burst':'Размер допустимого всплеска запросов', 'out_key':'Путь для сохранения закрытого ключа', 'out_csr':'Путь для сохранения CSR',
        'ca_url':'Адрес сервера выпуска', 'out_cert':'Путь для сохранения сертификата', 'cert':'Путь к сертификату', 'untrusted':'Путь к промежуточному сертификату, можно повторять',
        'trusted':'Путь к доверенным корням', 'ocsp':'Выполнять проверку через OCSP', 'ocsp_url':'Адрес OCSP-ответчика', 'mode':'Режим проверки цепочки или полной проверки',
        'validation_time':'Время проверки ISO 8601 с часовым поясом', 'file':'Путь к проверяемому или подписываемому файлу', 'key':'Путь к закрытому ключу',
        'signature':'Путь к отделённой подписи', 'responder_cert':'Сертификат OCSP-ответчика', 'responder_key':'Закрытый ключ OCSP-ответчика',
        'cache_ttl':'Срок действия OCSP-ответа в секундах', 'responder_id':'Форма идентификатора OCSP-ответчика', 'chain_file':'Файл контрольного хеша аудита',
        'since':'Начальная метка времени ISO 8601', 'until':'Конечная метка времени ISO 8601', 'level':'Уровень события аудита',
        'operation':'Тип операции аудита', 'verify':'Проверить целостность журнала', 'ct_log':'Путь к симулированному журналу CT',
    }
    def describe_arguments(current):
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                for child in action.choices.values(): describe_arguments(child)
            elif action.help is None and action.dest in help_text:
                action.help = help_text[action.dest]
    describe_arguments(parser)
    args = parser.parse_args(argv)
    try:
        logging.basicConfig(filename=None if args.group == 'audit' else args.log_file, level=logging.INFO,
            format='%(asctime)s.%(msecs)03d %(levelname)s %(message)s', datefmt='%Y-%m-%dT%H:%M:%S', force=True)
        if args.group != 'audit':
            if args.group == 'client':
                if args.command == 'gen-csr': directory = Path(args.out_key).parent
                elif args.command == 'request-cert': directory = Path(args.out_cert).parent
                elif args.command in ('validate', 'verify-signature'): directory = Path(args.trusted).parent.parent
                elif args.command == 'sign': directory = Path(args.key).parent
                else: directory = Path(args.ca_cert).parent.parent
            elif args.group == 'ca' and args.command == 'init': directory = Path(args.out_dir)
            elif args.group == 'ca' and args.command == 'issue-intermediate': directory = Path(args.db_path).parent if args.db_path else Path(args.out_dir)
            elif args.group == 'ca' and args.command in ('issue-cert', 'issue-ocsp-cert'):
                directory = Path(args.db_path).parent if args.db_path else Path(args.ca_cert).parent.parent
            else: directory = Path(args.db_path).parent
            audit.ensure(directory/'audit')
        if args.group == 'audit':
            if args.command == 'ct-verify':
                cert = x509.load_pem_x509_certificate(Path(args.cert).read_bytes())
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                rows = Path(args.ct_log).read_text(encoding='utf-8').splitlines()
                if not any(len(fields) >= 4 and fields[1] == format(cert.serial_number, 'X') and fields[3] == fingerprint for fields in (line.split('\t') for line in rows)):
                    raise ValueError('Сертификат не найден в журнале CT')
                print('Сертификат найден в журнале CT')
                return 0
            if args.command == 'verify':
                audit.verify(args.log_file, args.chain_file)
                print('Целостность журнала подтверждена')
                return 0
            if args.verify: audit.verify(args.log_file, args.chain_file)
            entries = audit.query(args.log_file, args.since, args.until, args.level, args.operation, args.serial)
            if args.format == 'json': print(json.dumps(entries, ensure_ascii=False, indent=2))
            elif args.format == 'csv':
                writer = csv.writer(sys.stdout, lineterminator='\n'); writer.writerow(['timestamp','level','operation','outcome','details'])
                for entry in entries: writer.writerow([entry['timestamp'],entry['level'],entry['operation'],entry['outcome'],json.dumps(entry['details'],ensure_ascii=False)])
            else:
                for entry in entries: print(entry['timestamp'], entry['level'], entry['operation'], entry['outcome'], json.dumps(entry['details'],ensure_ascii=False))
            return 0
        if args.group == 'db':
            database.init_db(args.db_path)
            print('База данных готова')
            return 0
        if args.group == 'client':
            if args.command == 'sign':
                code_signing.sign(args.file, args.key, args.signature)
                print('Файл подписан')
                return 0
            if args.command == 'verify-signature':
                code_signing.verify(args.file, args.signature, args.cert, args.trusted, args.untrusted)
                print('Подпись и цепочка действительны')
                return 0
            if args.command == 'gen-csr':
                size = args.key_size or (2048 if args.key_type == 'rsa' else 256)
                client.generate_csr(args.subject, args.key_type, size, args.san, args.out_key, args.out_csr)
                print('Предупреждение: закрытый ключ сохранён без шифрования', file=sys.stderr)
                print('CSR создан')
                return 0
            if args.command == 'request-cert':
                client.request_certificate(args.csr, args.template, args.ca_url, args.out_cert)
                print('Сертификат получен')
                return 0
            cert = x509.load_pem_x509_certificate(Path(args.cert).read_bytes())
            if args.command == 'check-status':
                issuer = x509.load_pem_x509_certificate(Path(args.ca_cert).read_bytes())
                result = revocation_check.check_status(cert, issuer, args.crl, args.ocsp_url)
                print(json.dumps(result, ensure_ascii=False))
                return 0 if result['status'] == 'good' else 1
            intermediates = [cert for path in args.untrusted for cert in validation.load_bundle(path)]
            from datetime import datetime
            when = datetime.fromisoformat(args.validation_time.replace('Z', '+00:00')) if args.validation_time else None
            result = validation.validate(cert, intermediates, validation.load_bundle(args.trusted), when)
            for step in result['steps']: print(step)
            if not result['success']:
                print(result['error'], file=sys.stderr)
                return 1
            if args.mode == 'full':
                if len(result['chain']) < 2: raise ValueError('Не найден издатель сертификата')
                complete = True
                for checked, issuer in zip(result['chain'][:-1], result['chain'][1:]):
                    status_result = revocation_check.check_status(checked, issuer, args.crl, args.ocsp_url)
                    status_result['subject'] = checked.subject.rfc4514_string()
                    status_result['serial'] = format(checked.serial_number, 'X')
                    print(json.dumps(status_result, ensure_ascii=False))
                    if status_result['status'] != 'good': complete = False
                if not complete: return 1
            print('Проверка успешна')
            return 0
        if args.group == 'ocsp':
            if not Path(args.db_path).is_file(): raise ValueError('База данных не найдена')
            if args.cache_ttl <= 0: raise ValueError('cache-ttl должен быть положительным')
            ca_cert, responder_cert, key = ocsp.load_responder(args.ca_cert, args.responder_cert, args.responder_key)
            encoding = ocsp_protocol.OCSPResponderEncoding.NAME if args.responder_id == 'name' else ocsp_protocol.OCSPResponderEncoding.HASH
            server = ocsp_responder.make_server(args.host, args.port, args.db_path, ca_cert, responder_cert, key, args.cache_ttl, encoding, args.rate_limit, args.rate_burst)
            audit.append(Path(args.db_path).parent/'audit', 'ocsp_server', 'started')
            logging.info('OCSP-ответчик запущен на %s:%s', *server.server_address)
            try: server.serve_forever()
            except KeyboardInterrupt: pass
            finally:
                server.server_close()
                audit.append(Path(args.db_path).parent/'audit', 'ocsp_server', 'stopped')
            return 0
        if args.group == 'repo':
            if not Path(args.db_path).is_file(): raise ValueError('База данных не найдена')
            server = repository.make_server(args.host, args.port, args.db_path, args.cert_dir, args.ca_cert, args.ca_key, args.ca_pass_file, args.rate_limit, args.rate_burst)
            logging.info('Репозиторий запущен на %s:%s', *server.server_address)
            try: server.serve_forever()
            except KeyboardInterrupt: pass
            finally: server.server_close()
            return 0
        if args.command == 'list-certs':
            rows = database.list_certificates(args.db_path, args.status, args.issuer, args.from_date, args.to_date)
            fields = ['serial_hex', 'subject', 'issuer', 'not_after', 'status']
            if args.format == 'json': print(json.dumps(rows, ensure_ascii=False, indent=2))
            elif args.format == 'csv':
                writer = csv.DictWriter(sys.stdout, fieldnames=fields, extrasaction='ignore', lineterminator='\n')
                writer.writeheader(); writer.writerows(rows)
            else:
                print('\t'.join(fields))
                for row in rows: print('\t'.join(str(row[field]) for field in fields))
            return 0
        if args.command == 'show-cert':
            row = database.get(args.db_path, args.serial)
            if row is None: raise ValueError('Сертификат не найден')
            logging.info('Получен сертификат %s', row['serial_hex'])
            print(row['cert_pem'], end='')
            return 0
        if args.command == 'revoke':
            if args.crl and not all([args.ca_cert, args.ca_key, args.ca_pass_file]):
                raise ValueError('Для обновления --crl укажите --ca-cert, --ca-key и --ca-pass-file')
            if args.crl:
                row = database.get(args.db_path, args.serial)
                if row is None: raise ValueError('Сертификат не найден')
                from .issuance import load_ca
                issuer, _ = load_ca(args.ca_cert, args.ca_key, args.ca_pass_file)
                if row['issuer'] != issuer.subject.rfc4514_string():
                    raise ValueError('Выбранный УЦ не является издателем сертификата')
            changed = revocation.revoke(args.db_path, args.serial, args.reason)
            print('Сертификат отозван' if changed else 'Сертификат уже отозван')
            if args.crl and changed:
                crl.generate(args.db_path, args.ca_cert, args.ca_key, args.ca_pass_file, args.crl)
            return 0
        if args.command == 'compromise':
            supplied = (args.crl, args.ca_cert, args.ca_key, args.ca_pass_file)
            if any(supplied) and not all(supplied): raise ValueError('Для экстренного CRL укажите --crl, --ca-cert, --ca-key и --ca-pass-file')
            if args.crl:
                from .issuance import load_ca
                subject = x509.load_pem_x509_certificate(Path(args.cert).read_bytes())
                issuer, _ = load_ca(args.ca_cert, args.ca_key, args.ca_pass_file)
                if subject.issuer != issuer.subject: raise ValueError('Указан неверный издатель')
            serial_number = compromise.mark(args.db_path, args.cert, args.reason)
            if args.crl: crl.generate(args.db_path, args.ca_cert, args.ca_key, args.ca_pass_file, args.crl)
            print(f'Компрометация зафиксирована, сертификат {serial_number} отозван')
            return 0
        if args.command == 'gen-crl':
            root = Path(args.out_dir)
            if args.ca in ('root', 'intermediate'):
                name = args.ca
                cert_path = root / 'certs' / ('ca.cert.pem' if name == 'root' else 'intermediate.cert.pem')
                key_path = root / 'private' / ('ca.key.pem' if name == 'root' else 'intermediate.key.pem')
            else:
                cert_path = Path(args.ca)
                name = cert_path.stem
                key_path = None
            key_path = args.ca_key or key_path
            if key_path is None: raise ValueError('Для указанного сертификата нужен --ca-key')
            output = args.out_file or root / 'crl' / (name + '.crl.pem')
            print(f'CRL создан: {crl.generate(args.db_path, cert_path, key_path, args.ca_pass_file, output, args.next_update)}')
            return 0
        if args.command != 'init':
            path = issue_intermediate(args) if args.command == 'issue-intermediate' else issue_leaf(args)
            print(f'Сертификат создан: {path}')
            return 0
        if len(args.subject) != 1:
            raise ValueError('Укажите ровно один --subject')
        passphrase = Path(args.passphrase_file).read_bytes().rstrip(b'\r\n')
        size = args.key_size if args.key_size is not None else (4096 if args.key_type == 'rsa' else 384)
        path = initialize(args.subject[0], args.key_type, size, passphrase, args.out_dir, args.validity_days)
        print(f'Корневой сертификат создан: {path}')
        return 0
    except (OSError, ValueError, OverflowError, sqlite3.Error, InvalidSignature) as error:
        logging.error('%s', error)
        if args.log_file and args.group != 'audit':
            print(f'Ошибка: {error}', file=sys.stderr)
        return 1
