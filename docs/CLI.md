# Справочник CLI

Команды доступны как `micropki` после установки. Примеры использования находятся в README.

## ca init

```text
usage: micropki ca init [-h] --subject SUBJECT [--key-type {rsa,ecc}]
                        [--key-size KEY_SIZE]
                        --passphrase-file PASSPHRASE_FILE [--out-dir OUT_DIR]
                        [--validity-days VALIDITY_DAYS] [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --subject SUBJECT     Отличительное имя субъекта
  --key-type {rsa,ecc}  Тип ключа RSA или ECC
  --key-size KEY_SIZE   Размер ключа в битах
  --passphrase-file PASSPHRASE_FILE
                        Файл парольной фразы ключа
  --out-dir OUT_DIR     Каталог выходных файлов
  --validity-days VALIDITY_DAYS
                        Срок действия в днях
  --log-file LOG_FILE   Файл журнала
```

## ca issue-intermediate

```text
usage: micropki ca issue-intermediate [-h] --root-cert ROOT_CERT
                                      --root-key ROOT_KEY
                                      --root-pass-file ROOT_PASS_FILE
                                      --subject SUBJECT
                                      --passphrase-file PASSPHRASE_FILE
                                      [--key-type {rsa,ecc}]
                                      [--key-size KEY_SIZE]
                                      [--out-dir OUT_DIR]
                                      [--validity-days VALIDITY_DAYS]
                                      [--pathlen PATHLEN]
                                      [--log-file LOG_FILE]
                                      [--db-path DB_PATH]

options:
  -h, --help            show this help message and exit
  --root-cert ROOT_CERT
                        PEM корневого УЦ
  --root-key ROOT_KEY   Закрытый ключ корневого УЦ
  --root-pass-file ROOT_PASS_FILE
                        Файл парольной фразы корневого УЦ
  --subject SUBJECT     Отличительное имя субъекта
  --passphrase-file PASSPHRASE_FILE
                        Файл парольной фразы ключа
  --key-type {rsa,ecc}  Тип ключа RSA или ECC
  --key-size KEY_SIZE   Размер ключа в битах
  --out-dir OUT_DIR     Каталог выходных файлов
  --validity-days VALIDITY_DAYS
                        Срок действия в днях
  --pathlen PATHLEN     Ограничение длины пути
  --log-file LOG_FILE   Файл журнала
  --db-path DB_PATH     Путь к SQLite
```

## ca issue-cert

```text
usage: micropki ca issue-cert [-h] --ca-cert CA_CERT --ca-key CA_KEY
                              --ca-pass-file CA_PASS_FILE [--subject SUBJECT]
                              [--csr CSR]
                              --template {server,client,code_signing}
                              [--san SAN] [--key-type {rsa,ecc}]
                              [--out-dir OUT_DIR]
                              [--validity-days VALIDITY_DAYS]
                              [--log-file LOG_FILE] [--db-path DB_PATH]

options:
  -h, --help            show this help message and exit
  --ca-cert CA_CERT     PEM сертификата издателя
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --subject SUBJECT     Отличительное имя субъекта
  --csr CSR             Путь к CSR в PEM
  --template {server,client,code_signing}
                        Профиль сертификата
  --san SAN             Альтернативное имя типа dns, ip, email или uri, можно
                        повторять
  --key-type {rsa,ecc}  Тип ключа RSA или ECC
  --out-dir OUT_DIR     Каталог выходных файлов
  --validity-days VALIDITY_DAYS
                        Срок действия в днях
  --log-file LOG_FILE   Файл журнала
  --db-path DB_PATH     Путь к SQLite
```

## ca issue-ocsp-cert

```text
usage: micropki ca issue-ocsp-cert [-h] --ca-cert CA_CERT --ca-key CA_KEY
                                   --ca-pass-file CA_PASS_FILE
                                   --subject SUBJECT [--san SAN]
                                   [--key-type {rsa,ecc}]
                                   [--key-size KEY_SIZE] [--out-dir OUT_DIR]
                                   [--validity-days VALIDITY_DAYS]
                                   [--db-path DB_PATH] [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --ca-cert CA_CERT     PEM сертификата издателя
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --subject SUBJECT     Отличительное имя субъекта
  --san SAN             Альтернативное имя типа dns, ip, email или uri, можно
                        повторять
  --key-type {rsa,ecc}  Тип ключа RSA или ECC
  --key-size KEY_SIZE   Размер ключа в битах
  --out-dir OUT_DIR     Каталог выходных файлов
  --validity-days VALIDITY_DAYS
                        Срок действия в днях
  --db-path DB_PATH     Путь к SQLite
  --log-file LOG_FILE   Файл журнала
```

## ca list-certs

```text
usage: micropki ca list-certs [-h] [--db-path DB_PATH]
                              [--status {valid,revoked,expired}]
                              [--format {table,json,csv}] [--issuer ISSUER]
                              [--from-date FROM_DATE] [--to-date TO_DATE]
                              [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --db-path DB_PATH     Путь к SQLite
  --status {valid,revoked,expired}
                        Фильтр статуса
  --format {table,json,csv}
                        Формат вывода
  --issuer ISSUER       Фильтр имени издателя
  --from-date FROM_DATE
                        Начало диапазона дат
  --to-date TO_DATE     Конец диапазона дат
  --log-file LOG_FILE   Файл журнала
```

## ca show-cert

```text
usage: micropki ca show-cert [-h] [--db-path DB_PATH] [--format {pem}]
                             [--log-file LOG_FILE]
                             serial

positional arguments:
  serial               Серийный номер в hex

options:
  -h, --help           show this help message and exit
  --db-path DB_PATH    Путь к SQLite
  --format {pem}       Формат вывода
  --log-file LOG_FILE  Файл журнала
```

## ca revoke

```text
usage: micropki ca revoke [-h] [--reason REASON] [--db-path DB_PATH]
                          [--crl CRL] [--ca-cert CA_CERT] [--ca-key CA_KEY]
                          [--ca-pass-file CA_PASS_FILE] [--force]
                          [--log-file LOG_FILE]
                          serial

positional arguments:
  serial                Серийный номер в hex

options:
  -h, --help            show this help message and exit
  --reason REASON       Причина отзыва
  --db-path DB_PATH     Путь к SQLite
  --crl CRL             Путь или URL списка отзыва
  --ca-cert CA_CERT     PEM сертификата издателя
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --force               Выполнить без подтверждения
  --log-file LOG_FILE   Файл журнала
```

## ca gen-crl

```text
usage: micropki ca gen-crl [-h] --ca CA [--ca-key CA_KEY]
                           --ca-pass-file CA_PASS_FILE [--db-path DB_PATH]
                           [--out-dir OUT_DIR] [--out-file OUT_FILE]
                           [--next-update NEXT_UPDATE] [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --ca CA               УЦ root, intermediate или путь к сертификату
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --db-path DB_PATH     Путь к SQLite
  --out-dir OUT_DIR     Каталог выходных файлов
  --out-file OUT_FILE   Путь выходного файла CRL
  --next-update NEXT_UPDATE
                        Срок актуальности CRL в днях
  --log-file LOG_FILE   Файл журнала
```

## ca compromise

```text
usage: micropki ca compromise [-h] --cert CERT [--reason REASON]
                              [--db-path DB_PATH] [--force]
                              [--log-file LOG_FILE] [--ca-cert CA_CERT]
                              [--ca-key CA_KEY] [--ca-pass-file CA_PASS_FILE]
                              [--crl CRL]

options:
  -h, --help            show this help message and exit
  --cert CERT           Путь к сертификату
  --reason REASON       Причина отзыва
  --db-path DB_PATH     Путь к SQLite
  --force               Выполнить без подтверждения
  --log-file LOG_FILE   Файл журнала
  --ca-cert CA_CERT     PEM сертификата издателя
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --crl CRL             Путь или URL списка отзыва
```

## db init

```text
usage: micropki db init [-h] [--db-path DB_PATH] [--log-file LOG_FILE]

options:
  -h, --help           show this help message and exit
  --db-path DB_PATH    Путь к SQLite
  --log-file LOG_FILE  Файл журнала
```

## repo serve

```text
usage: micropki repo serve [-h] [--host HOST] [--port PORT]
                           [--db-path DB_PATH] [--cert-dir CERT_DIR]
                           [--log-file LOG_FILE] [--ca-cert CA_CERT]
                           [--ca-key CA_KEY] [--ca-pass-file CA_PASS_FILE]
                           [--rate-limit RATE_LIMIT] [--rate-burst RATE_BURST]

options:
  -h, --help            show this help message and exit
  --host HOST           Адрес привязки сервера
  --port PORT           Порт сервера
  --db-path DB_PATH     Путь к SQLite
  --cert-dir CERT_DIR   Каталог сертификатов
  --log-file LOG_FILE   Файл журнала
  --ca-cert CA_CERT     PEM сертификата издателя
  --ca-key CA_KEY       Закрытый ключ издателя
  --ca-pass-file CA_PASS_FILE
                        Файл парольной фразы издателя
  --rate-limit RATE_LIMIT
                        Максимальное число запросов в секунду на IP, 0
                        отключает
  --rate-burst RATE_BURST
                        Размер допустимого всплеска запросов
```

## ocsp serve

```text
usage: micropki ocsp serve [-h] [--host HOST] [--port PORT]
                           [--db-path DB_PATH] --responder-cert RESPONDER_CERT
                           --responder-key RESPONDER_KEY --ca-cert CA_CERT
                           [--cache-ttl CACHE_TTL] [--responder-id {name,key}]
                           [--log-file LOG_FILE] [--rate-limit RATE_LIMIT]
                           [--rate-burst RATE_BURST]

options:
  -h, --help            show this help message and exit
  --host HOST           Адрес привязки сервера
  --port PORT           Порт сервера
  --db-path DB_PATH     Путь к SQLite
  --responder-cert RESPONDER_CERT
                        Сертификат OCSP-ответчика
  --responder-key RESPONDER_KEY
                        Закрытый ключ OCSP-ответчика
  --ca-cert CA_CERT     PEM сертификата издателя
  --cache-ttl CACHE_TTL
                        Срок действия OCSP-ответа в секундах
  --responder-id {name,key}
                        Форма идентификатора OCSP-ответчика
  --log-file LOG_FILE   Файл журнала
  --rate-limit RATE_LIMIT
                        Максимальное число запросов в секунду на IP, 0
                        отключает
  --rate-burst RATE_BURST
                        Размер допустимого всплеска запросов
```

## client gen-csr

```text
usage: micropki client gen-csr [-h] --subject SUBJECT [--key-type {rsa,ecc}]
                               [--key-size KEY_SIZE] [--san SAN]
                               [--out-key OUT_KEY] [--out-csr OUT_CSR]
                               [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --subject SUBJECT     Отличительное имя субъекта
  --key-type {rsa,ecc}  Тип ключа RSA или ECC
  --key-size KEY_SIZE   Размер ключа в битах
  --san SAN             Альтернативное имя типа dns, ip, email или uri, можно
                        повторять
  --out-key OUT_KEY     Путь для сохранения закрытого ключа
  --out-csr OUT_CSR     Путь для сохранения CSR
  --log-file LOG_FILE   Файл журнала
```

## client request-cert

```text
usage: micropki client request-cert [-h] --csr CSR
                                    --template {server,client,code_signing}
                                    --ca-url CA_URL [--out-cert OUT_CERT]
                                    [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --csr CSR             Путь к CSR в PEM
  --template {server,client,code_signing}
                        Профиль сертификата
  --ca-url CA_URL       Адрес сервера выпуска
  --out-cert OUT_CERT   Путь для сохранения сертификата
  --log-file LOG_FILE   Файл журнала
```

## client validate

```text
usage: micropki client validate [-h] --cert CERT [--untrusted UNTRUSTED]
                                [--trusted TRUSTED] [--crl CRL] [--ocsp]
                                [--ocsp-url OCSP_URL] [--mode {chain,full}]
                                [--validation-time VALIDATION_TIME]
                                [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --cert CERT           Путь к сертификату
  --untrusted UNTRUSTED
                        Путь к промежуточному сертификату, можно повторять
  --trusted TRUSTED     Путь к доверенным корням
  --crl CRL             Путь или URL списка отзыва
  --ocsp                Выполнять проверку через OCSP
  --ocsp-url OCSP_URL   Адрес OCSP-ответчика
  --mode {chain,full}   Режим проверки цепочки или полной проверки
  --validation-time VALIDATION_TIME
                        Время проверки ISO 8601 с часовым поясом
  --log-file LOG_FILE   Файл журнала
```

## client check-status

```text
usage: micropki client check-status [-h] --cert CERT --ca-cert CA_CERT
                                    [--crl CRL] [--ocsp-url OCSP_URL]
                                    [--log-file LOG_FILE]

options:
  -h, --help           show this help message and exit
  --cert CERT          Путь к сертификату
  --ca-cert CA_CERT    PEM сертификата издателя
  --crl CRL            Путь или URL списка отзыва
  --ocsp-url OCSP_URL  Адрес OCSP-ответчика
  --log-file LOG_FILE  Файл журнала
```

## client sign

```text
usage: micropki client sign [-h] --file FILE --key KEY --signature SIGNATURE
                            [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --file FILE           Путь к проверяемому или подписываемому файлу
  --key KEY             Путь к закрытому ключу
  --signature SIGNATURE
                        Путь к отделённой подписи
  --log-file LOG_FILE   Файл журнала
```

## client verify-signature

```text
usage: micropki client verify-signature [-h] --file FILE --signature SIGNATURE
                                        --cert CERT --trusted TRUSTED
                                        [--untrusted UNTRUSTED]
                                        [--log-file LOG_FILE]

options:
  -h, --help            show this help message and exit
  --file FILE           Путь к проверяемому или подписываемому файлу
  --signature SIGNATURE
                        Путь к отделённой подписи
  --cert CERT           Путь к сертификату
  --trusted TRUSTED     Путь к доверенным корням
  --untrusted UNTRUSTED
                        Путь к промежуточному сертификату, можно повторять
  --log-file LOG_FILE   Файл журнала
```

## audit query

```text
usage: micropki audit query [-h] [--log-file LOG_FILE]
                            [--chain-file CHAIN_FILE] [--from SINCE]
                            [--to UNTIL] [--level {INFO,WARNING,ERROR,AUDIT}]
                            [--operation OPERATION] [--serial SERIAL]
                            [--format {table,json,csv}] [--verify]

options:
  -h, --help            show this help message and exit
  --log-file LOG_FILE   Файл журнала
  --chain-file CHAIN_FILE
                        Файл контрольного хеша аудита
  --from SINCE          Начальная метка времени ISO 8601
  --to UNTIL            Конечная метка времени ISO 8601
  --level {INFO,WARNING,ERROR,AUDIT}
                        Уровень события аудита
  --operation OPERATION
                        Тип операции аудита
  --serial SERIAL       Серийный номер в hex
  --format {table,json,csv}
                        Формат вывода
  --verify              Проверить целостность журнала
```

## audit verify

```text
usage: micropki audit verify [-h] [--log-file LOG_FILE]
                             [--chain-file CHAIN_FILE]

options:
  -h, --help            show this help message and exit
  --log-file LOG_FILE   Файл журнала
  --chain-file CHAIN_FILE
                        Файл контрольного хеша аудита
```

## audit ct-verify

```text
usage: micropki audit ct-verify [-h] --cert CERT [--ct-log CT_LOG]
                                [--log-file LOG_FILE]

options:
  -h, --help           show this help message and exit
  --cert CERT          Путь к сертификату
  --ct-log CT_LOG      Путь к симулированному журналу CT
  --log-file LOG_FILE  Файл журнала
```
