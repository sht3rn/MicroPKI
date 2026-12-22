# MicroPKI

MicroPKI — учебная инфраструктура открытых ключей с удостоверяющими центрами, отзывом, клиентской проверкой и аудитом.

Проект создаёт иерархию УЦ и сертификаты трёх профилей, хранит их в SQLite, распространяет сертификаты и CRL по HTTP, отвечает на OCSP-запросы, проверяет цепочки, применяет политики и записывает аудит. Итоговая демонстрация показывает TLS и подпись файла.

[Схема архитектуры](docs/ARCHITECTURE.md) · [HTTP API](docs/API.md) · [Тестирование](docs/TESTING.md) · [Ограничения безопасности](docs/SECURITY.md) · [Справка CLI](docs/CLI.md)

![Архитектура MicroPKI](docs/architecture.svg)

## Установка в PowerShell

Требуются Python 3.10 или новее, pip и пакеты cryptography и asn1crypto. Для тестов используется pytest, для независимой проверки — OpenSSL.

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[test]"
```

## Создание корневого УЦ

```powershell
New-Item -ItemType Directory -Force secrets | Out-Null
[System.IO.File]::WriteAllText("$PWD\secrets\ca.pass", "demo-password")
.\.venv\Scripts\micropki ca init --subject "CN=Demo Root CA,O=MicroPKI" --key-type ecc --key-size 384 --passphrase-file secrets/ca.pass --out-dir pki
```

Доступны RSA-4096 и ECC P-384. Пароль считывается из файла, завершающие символы перевода строки удаляются. Создаются `pki/private/ca.key.pem`, `pki/certs/ca.cert.pem` и `pki/policy.txt`. На Windows следует ограничить доступ к файлам ключа и пароля с помощью ACL. Повторная инициализация в том же каталоге отклоняется.

Пароль в примере предназначен только для демонстрации. Проект учебный и не предназначен для производственного применения. Секреты и созданные ключи нельзя размещать в Git.

## Проверка

```powershell
.\.venv\Scripts\python -m pytest -q
openssl x509 -in pki/certs/ca.cert.pem -text -noout
openssl verify -CAfile pki/certs/ca.cert.pem pki/certs/ca.cert.pem
```

Если OpenSSL установлен локально для этого проекта и не добавлен в PATH, в PowerShell можно использовать полный путь:

```powershell
$openssl = "$env:LOCALAPPDATA\MicroPKI\OpenSSL-bin\bin\openssl.exe"
& $openssl x509 -in pki/certs/ca.cert.pem -text -noout
& $openssl verify -CAfile pki/certs/ca.cert.pem pki/certs/ca.cert.pem
```

Для демонстрации используйте `.\.venv\Scripts\python demo\demo_sprint1.py`. Аргумент `--log-file` направляет журнал в файл, иначе он выводится в stderr.

Сценарий защиты и основные пояснения находятся в [DEMO.md](DEMO.md).

## Спринт 2

После создания корневого УЦ выполните следующие команды в PowerShell. Для примера используется тот же файл парольной фразы, что и у корня.

```powershell
.\.venv\Scripts\micropki ca issue-intermediate --root-cert pki/certs/ca.cert.pem --root-key pki/private/ca.key.pem --root-pass-file secrets/ca.pass --subject "CN=Intermediate CA,O=MicroPKI" --key-type ecc --passphrase-file secrets/ca.pass --out-dir pki
.\.venv\Scripts\micropki ca issue-cert --ca-cert pki/certs/intermediate.cert.pem --ca-key pki/private/intermediate.key.pem --ca-pass-file secrets/ca.pass --subject "CN=example.com" --template server --san dns:example.com --key-type ecc --out-dir pki/certs
```

Другие шаблоны — `client` и `code_signing`. Параметр `--san` можно повторять. Серверу нужен хотя бы один DNS или IP SAN. Для клиента поддерживаются DNS и email, для подписи кода — DNS и URI. Имя файла конечного сертификата содержит его серийный номер. Соседний файл `.key.pem` содержит незашифрованный ключ.

Проверка цепочки с установленным локально OpenSSL:

```powershell
$openssl = "$env:LOCALAPPDATA\MicroPKI\OpenSSL-bin\bin\openssl.exe"
& $openssl verify -CAfile pki/certs/ca.cert.pem -untrusted pki/certs/intermediate.cert.pem <путь-к-сертификату>
& $openssl x509 -in <путь-к-сертификату> -text -noout
```

Для отдельной демонстрации запустите `.\.venv\Scripts\python demo\demo_sprint2.py`.

## Спринт 3

```powershell
.\.venv\Scripts\micropki db init --db-path pki/micropki.db
.\.venv\Scripts\micropki ca list-certs --db-path pki/micropki.db --format table
.\.venv\Scripts\micropki ca show-cert <серийный-номер-hex> --db-path pki/micropki.db
.\.venv\Scripts\micropki repo serve --db-path pki/micropki.db --cert-dir pki/certs --host 127.0.0.1 --port 8080
```

В другом терминале доступны `curl.exe http://127.0.0.1:8080/ca/root`, `curl.exe http://127.0.0.1:8080/ca/intermediate` и `curl.exe http://127.0.0.1:8080/certificate/<серийный-номер-hex>`. Остановить сервер можно с помощью Ctrl+C.

Команды выпуска автоматически создают или используют `micropki.db` в каталоге PKI и добавляют сертификат в БД. Для другого расположения передайте `--db-path` командам выпуска. При первом выпуске сертификат издателя также регистрируется в БД. Для `list-certs` доступны фильтры `--status`, `--issuer`, `--from-date`, `--to-date` и форматы `table`, `json`, `csv`. Для демонстрации запустите `.\.venv\Scripts\python demo\demo_sprint3.py`.

## Спринт 4

После выпуска сертификата узнайте его номер через `ca list-certs` и выполните:

```powershell
.\.venv\Scripts\micropki ca revoke <серийный-номер-hex> --reason keyCompromise --db-path pki/micropki.db
.\.venv\Scripts\micropki ca gen-crl --ca intermediate --out-dir pki --db-path pki/micropki.db --ca-pass-file secrets/ca.pass
& "$env:LOCALAPPDATA\MicroPKI\OpenSSL-bin\bin\openssl.exe" crl -in pki/crl/intermediate.crl.pem -text -noout
& "$env:LOCALAPPDATA\MicroPKI\OpenSSL-bin\bin\openssl.exe" crl -in pki/crl/intermediate.crl.pem -CAfile pki/certs/intermediate.cert.pem -noout
```

Для корневого УЦ используйте `--ca root`. Причины включают `unspecified`, `keyCompromise`, `cACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold`, `removeFromCRL`, `privilegeWithdrawn`, `aACompromise`. При запущенном репозитории `curl.exe http://127.0.0.1:8080/crl` получает список промежуточного УЦ, а `curl.exe "http://127.0.0.1:8080/crl?ca=root"` — корневого. Списки сохраняются в формате PEM, HTTP выдаёт `application/pkix-crl` согласно заданию.

Для одновременного отзыва и обновления выбранного CRL поддерживаются `--crl`, `--ca-cert`, `--ca-key` и `--ca-pass-file` команды `revoke`. Если генерация CRL завершится ошибкой, отзыв в БД сохраняется, а CRL нужно повторно сформировать командой `gen-crl`. Демонстрация доступна через `.\.venv\Scripts\python demo\demo_sprint4.py`.

## Спринт 5

Выпустите сертификат ответчика в отдельный каталог, чтобы найти его ключ и сертификат:

```powershell
.\.venv\Scripts\micropki ca issue-ocsp-cert --ca-cert pki/certs/intermediate.cert.pem --ca-key pki/private/intermediate.key.pem --ca-pass-file secrets/ca.pass --subject "CN=OCSP Responder" --key-type ecc --key-size 256 --out-dir pki/ocsp
.\.venv\Scripts\micropki ocsp serve --db-path pki/micropki.db --ca-cert pki/certs/intermediate.cert.pem --responder-cert <путь-к-ocsp.cert.pem> --responder-key <путь-к-ocsp.key.pem>
```

Серийный номер определяет имена файлов. После запуска сервера запрос можно отправить командой OpenSSL `ocsp`, передав `-issuer pki/certs/intermediate.cert.pem`, `-cert <сертификат>`, `-url http://127.0.0.1:8081/ocsp`, `-CAfile pki/certs/ca.cert.pem` и `-verify_other <сертификат-ответчика>`. `--responder-id name` выбирает идентификатор по имени вместо хеша ключа. `--cache-ttl` задаёт срок действия ответа, кэш ответов пока не реализован. Наличие nonce в запросе приводит к включению того же значения в ответ.

Демонстрация запускается через `.\.venv\Scripts\python demo\demo_sprint5.py`. Сервер учебный, принимает запросы по HTTP. Ключ ответчика хранится незашифрованным. Сервер поддерживает от 1 до 100 CertID в одном запросе и возвращает отдельный статус для каждого. Если хотя бы один CertID относится к другому издателю, весь запрос получает ответ `unauthorized`.

## Спринт 6

Для выпуска сертификатов через API запустите репозиторий с дополнительными аргументами `--ca-cert pki/certs/intermediate.cert.pem --ca-key pki/private/intermediate.key.pem --ca-pass-file secrets/ca.pass`. Эндпоинт `POST /request-cert` не требует аутентификации и предназначен только для локальной учебной демонстрации. Публиковать такой сервис в сети небезопасно.

```powershell
.\.venv\Scripts\micropki client gen-csr --subject "CN=localhost" --key-type ecc --san dns:localhost --out-key key.pem --out-csr request.csr.pem
.\.venv\Scripts\micropki client request-cert --csr request.csr.pem --template server --ca-url http://127.0.0.1:8080 --out-cert cert.pem
.\.venv\Scripts\micropki client validate --cert cert.pem --trusted pki/certs/ca.cert.pem --untrusted pki/certs/intermediate.cert.pem --mode chain
.\.venv\Scripts\micropki client check-status --cert cert.pem --ca-cert pki/certs/intermediate.cert.pem --crl pki/crl/intermediate.crl.pem
```

Для полной проверки используйте `--mode full` и укажите CRL каждого издателя повторяющимися аргументами, например `--crl pki/crl/intermediate.crl.pem --crl pki/crl/root.crl.pem`. Можно также повторять `--ocsp-url` для разных ответчиков. Для каждого сертификата до доверенного корня отдельно проверяется OCSP, при ошибке или неизвестном статусе используется подходящий подписанный CRL. Также учитываются адреса OCSP из AIA и CRL из CDP. Если статус хотя бы одного сертификата недоступен или сертификат отозван, полная проверка завершается ошибкой. Доверенный корень считается точкой доверия и отдельно на отзыв не проверяется.

Генерируемый клиентский ключ хранится без шифрования. Автономная демонстрация запускается через `.\.venv\Scripts\python demo\demo_sprint6.py` и использует pytest.

Проверка пути упрощена для учебного проекта и не реализует все правила RFC 5280, включая ограничения имён и обработку политик сертификатов. Демо-API выпуска не аутентифицирует запросы и не подходит для производственной сети.

## Спринт 7

При выпуске применяются ограничения срока действия (3650 дней для корня, 1825 для промежуточного УЦ, 365 для конечного сертификата), размера ключей и расширений. Промежуточный УЦ имеет `pathLen=0`. Для клиентского сертификата требуется email в SAN, серверные wildcard-имена по умолчанию запрещены. Внешние CSR проверяются на допустимость ключа и алгоритма подписи.

В каталоге PKI создаются `audit/audit.log` и `audit/chain.dat` для аудита, а также `audit/ct.log` — упрощённая симуляция Certificate Transparency. Верификация и поиск доступны командами:

```powershell
.\.venv\Scripts\micropki audit verify --log-file pki/audit/audit.log --chain-file pki/audit/chain.dat
.\.venv\Scripts\micropki audit query --log-file pki/audit/audit.log --chain-file pki/audit/chain.dat --verify --operation issue --format json
.\.venv\Scripts\micropki audit ct-verify --cert <сертификат> --ct-log pki/audit/ct.log
.\.venv\Scripts\micropki ca compromise --cert <сертификат> --db-path pki/micropki.db --force
```

Компрометация отзывает сертификат и запрещает повторный выпуск для того же открытого ключа. Чтобы одновременно обновить CRL, передайте `--crl`, `--ca-cert`, `--ca-key` и `--ca-pass-file`. Без них CRL следует обновить командой `ca gen-crl`. На обоих серверах можно включить лимит флагами `--rate-limit 5 --rate-burst 10`. Журнал аудита содержит хеш-цепочку без внешней подписи, поэтому при возможности переписать и журнал, и контрольный файл она не защищает от полной подмены. CT здесь является локальной симуляцией, а не публичным журналом с деревом Меркла.

Демонстрация доступна через `.\.venv\Scripts\python demo\demo_sprint7.py`. Тесты используют временные каталоги, изменяют пробный журнал и имитируют компрометацию пробных ключей.

## Итоговая демонстрация

```powershell
.\.venv\Scripts\python demo\demo_full.py
```

Скрипт во временном каталоге создаёт иерархию УЦ, серверный и клиентский сертификаты, сертификаты подписи кода и OCSP, запускает HTTP-репозиторий, OCSP и HTTPS-сервер. Он проверяет цепочку и статус, подключение TLS с доверенным корнем, подпись файла и отклонение изменённого файла. Затем он отзывает серверный сертификат, обновляет CRL и показывает отказ при проверке отзыва, а также проверяет политики и журнал аудита. Серверы останавливаются автоматически. Ожидаемый результат — строки `[OK]` и нулевой код завершения. При повторном запуске создаётся новый временный каталог.

Итоговый скрипт выполняет TLS-проверку клиентом Python с доверенным корнем и флагом OpenSSL `VERIFY_CRL_CHECK_LEAF`. На Windows точная команда запуска приведена выше, отдельная настройка сервера не требуется. Для подписи и проверки файла также доступны команды `micropki client sign` и `micropki client verify-signature`, их параметры приведены в [справочнике](docs/CLI.md). Проверка включает EKU `codeSigning` и цепочку к доверенному корню, но не проверяет отзыв сертификата подписанта.

Инструкции для полного набора, отчёта покрытия и отдельного теста производительности на 1000 сертификатов находятся в [docs/TESTING.md](docs/TESTING.md). Подробный сценарий защиты — в [DEMO.md](DEMO.md). Технические источники включают [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), документацию [cryptography](https://cryptography.io/) и материалы учебного курса.
