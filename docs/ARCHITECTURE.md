# Архитектура MicroPKI

```mermaid
flowchart LR
    CLI[CLI micropki] --> CA[Корневой и промежуточный УЦ]
    CLI --> CLIENT[Клиент и проверка цепочек]
    CA --> DB[(SQLite)]
    CA --> AUDIT[Аудит и CT]
    CA --> CRL[Списки CRL]
    DB --> REPO[HTTP-репозиторий]
    CRL --> REPO
    DB --> OCSP[OCSP-ответчик]
    CLIENT --> REPO
    CLIENT --> OCSP
    CLIENT --> CRL
    CLIENT --> SIGN[Подпись и проверка файла]
```
