# Руководство пользователя CryptoCore

CryptoCore — учебная консольная утилита для AES-128, хеширования, проверки
MAC и получения ключей. Все примеры предназначены для тестовых данных.

## Установка

Откройте корень проекта в терминале. В Windows PowerShell:

~~~powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\cryptocore.exe --help
~~~

Для следующих примеров активируйте окружение через
`.\.venv\Scripts\Activate.ps1`. При ограничении политики PowerShell
заменяйте `cryptocore` полным путём к `.venv\Scripts\cryptocore.exe`.

В Linux, WSL и macOS:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cryptocore --help
~~~

В WSL создавайте отдельное окружение, например `.venv-wsl`, если в этом
каталоге уже есть Windows-окружение. Нужен Python 3.9 или новее.

## Шифрование и расшифрование

Создайте тестовый файл `sample.txt`. Сгенерируйте ключ при шифровании и
сохраните его в новый файл. AAD `7631` — hex-представление строки `v1`.

~~~text
cryptocore --algorithm aes --mode gcm --encrypt --input sample.txt --output sample.enc --save-key demo.key --aad 7631
cryptocore --algorithm aes --mode gcm --decrypt --input sample.enc --output sample.dec --key-file demo.key --aad 7631
~~~

Скопируйте AAD отдельно от шифротекста, если он нужен для воспроизведения
операции. GCM проверяет целостность AAD и не шифрует эти данные. Для больших
или бинарных метаданных замените `--aad 7631` на `--aad-file metadata.bin`
в обеих командах. Задание другого AAD приведёт к коду 1 и сохранению
существующего выходного файла.

В следующем примере используется открытый тестовый ключ NIST.
По очереди подставьте режим из таблицы вместо `MODE` в обе команды.

~~~text
cryptocore --algorithm aes --mode MODE --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input sample.txt --output sample.enc
cryptocore --algorithm aes --mode MODE --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input sample.enc --output sample.dec
~~~

| MODE | Описание и дополнительные параметры |
| --- | --- |
| `ecb` | Учебное сравнение блоков, PKCS#7. |
| `cbc` | PKCS#7 и 16-байтный IV в заголовке. |
| `cfb` | CFB-128 и 16-байтный IV в заголовке. |
| `ofb` | OFB и 16-байтный IV в заголовке. |
| `ctr` | Big-endian начальный счётчик длиной 16 байт в заголовке. |
| `gcm` | Nonce 12 байт и тег 16 байт. Принимает `--aad` или `--aad-file`. |
| `etm` | Общий контейнер Encrypt-then-MAC. Можно передать одинаковый `--etm-mode cbc` на обеих операциях. По умолчанию используется CTR. Принимает `--aad` или `--aad-file`. |
| `cbc-hmac` | Учебный контейнер CBC с HMAC, принимает `--aad`. |
| `ctr-hmac` | CTR с ротацией nonce и HMAC, принимает `--aad`. При шифровании `--ctr-segment-size` задаёт размер от 1 байта до 64 МиБ. |

`--iv` (синоним `--nonce`) используется при расшифровании CBC, CFB, OFB,
CTR или GCM, когда вход **не содержит** префикса IV/nonce. Для CBC/CFB/OFB/CTR
укажите 32 hex-символа, для GCM — 24. При шифровании CLI генерирует IV или
nonce самостоятельно. ECB и учебные аутентифицированные контейнеры следует
расшифровывать без `--iv`.

Если не указать `--output`, CLI допишет `.enc` или `.dec`
к полному имени входного файла. Без `--key`, `--key-file` или `--save-key`
при шифровании случайный ключ выводится в stdout. Ключ в `--key-file` —
32 hex-символа. Для Linux используйте права `0600`.

## Хеши, HMAC и CMAC

~~~text
cryptocore dgst --algorithm sha256 --input sample.txt --output checksums.txt
cryptocore dgst --algorithm sha3-256 --input sample.txt
sha256sum --check checksums.txt
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input sample.txt --output sample.hmac
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input sample.txt --verify sample.hmac
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input sample.txt --output sample.cmac
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input sample.txt --verify sample.cmac
~~~

Последовательность `--input -` читает бинарный stdin. Опция `--verify`
предназначена для полного HMAC/CMAC. SHA-256 можно проверить утилитой
`sha256sum`, SHA3-256 — сравнением digest через `openssl dgst -sha3-256`.
Для HMAC работает `--algorithm sha256`, для CMAC — `--algorithm aes`.
Оба алгоритма для MAC автоматически подставляются при отсутствии опции.

## Получение ключа

~~~text
cryptocore derive --password password --iterations 1 --salt 73616c74 --length 32
cryptocore derive --algorithm pbkdf2 --password-file password.bin --output derived.key
cryptocore derive --password-env CRYPTOCORE_PASSWORD --length 16
~~~

Первый вызов воспроизводит известный результат и печатает предупреждения
из-за параметров тестового вектора. По умолчанию берутся 100 000 итераций,
случайная соль из 16 байт и ключ длиной 32 байта. Соль, длину, итерации и
алгоритм сохраняют отдельно, чтобы воспроизвести результат. Ожидаемые байты
пароля из файла читаются вместе с переводами строк. Значение переменной
окружения и аргумента кодируется в UTF-8.

Выход `KEY_HEX  SALT_HEX` содержит секретный ключ. При `--output` этот
выход сохраняется, а в новый защищённый файл записываются только байты
ключа. Для `--key-file` команды AES нужен 16-байтный ключ в hex-формате,
поэтому бинарный файл `derived.key` для неё предварительно преобразуют.

## Быстрая справка и неполадки

| Задача или симптом | Команда либо действие |
| --- | --- |
| Посмотреть допустимые параметры | `cryptocore --help`, `cryptocore dgst --help`, `cryptocore derive --help`. |
| Команда не найдена | Активировать окружение или из него выполнить `python -m cryptocore`. |
| Путь с пробелами | Взять весь путь в кавычки. |
| Ошибка ключа | Проверить, что AES-128 получил 32 hex-символа или соответствующий защищённый файл. |
| Ошибка аутентификации | Сверить режим, ключ, AAD и целостность файла. |
| Ошибка записи | Проверить наличие каталога, права и свободное место. Для файла ключа выбрать новый путь. |
| Большой файл | Использовать GCM для потокового шифрования и зарезервировать место под временный снимок при расшифровании. Хеши и MAC также читают файл порциями. |
| Код завершения | 0 — успех, 1 — ошибка операции или проверки, 2 — неверные аргументы или ключ AES. |

OpenSSL позволяет сверить ECB/CBC/CFB/OFB/CTR через `openssl enc`. При
сравнении нужно учесть префикс IV CryptoCore. Для GCM тесты используют
OpenSSL EVP. Формат OpenPGP, который использует GPG, отличается от
контейнеров CryptoCore. [Параметры openssl enc](https://docs.openssl.org/3.0/man1/openssl-enc/).

Для тестовых сценариев с контролем целостности используйте GCM. Храните
ключ отдельно от зашифрованного файла, защищайте резервные копии ключей и
не добавляйте их в Git. Используйте длинные уникальные пароли и отдельный
случайный salt. Учебные значения, тестовые ключи и собственные реализации
CryptoCore не рассчитаны на защиту рабочих данных. [Ограничения проекта](../SECURITY.md).
