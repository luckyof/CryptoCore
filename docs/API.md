# API CryptoCore 0.8.0

Python 3.9+, PyCryptodome 3.23.0. Основные операции также доступны из
`cryptocore`. Файловые форматы и сигнатуры версий 0.6–0.7 сохранены.
Ограничения учебной реализации описаны в [SECURITY.md](../SECURITY.md).

`BytesLike` — `bytes`, `bytearray` или `memoryview`. `AADSource` также
принимает бинарный поток с `read(size)` или итератор байтовых фрагментов.
Для повторной операции откройте поток AAD заново. `Path` — `pathlib.Path`,
`BinaryIO` — открытый бинарный поток. Размеры указаны в байтах.

## `cryptocore.aes`

| Сигнатура | Назначение, результат и ошибки |
| --- | --- |
| `encrypt_block(key: bytes, plaintext: bytes) -> bytes` | Шифрует один 16-байтный блок без дополнения. Возвращает 16 байт. Неверный ключ вызывает `InvalidKeyError`, неверный блок — `ValueError`. |
| `decrypt_block(key: bytes, ciphertext: bytes) -> bytes` | Расшифровывает один 16-байтный блок. Неверный ключ вызывает `InvalidKeyError`, неверный блок — `InvalidCiphertextError`. |

~~~python
from cryptocore.aes import encrypt_block, decrypt_block

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # открытый вектор NIST
block = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
assert decrypt_block(key, encrypt_block(key, block)) == block
~~~

Блочный примитив предназначен для построения режимов и проверки векторов.
Шифрование блоков по отдельности раскрывает повторяющиеся участки.

## `cryptocore.modes`

| Сигнатура | Режим |
| --- | --- |
| `encrypt_ecb(plaintext: bytes, key: bytes) -> bytes` | ECB с PKCS#7. |
| `decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes` | ECB с проверкой PKCS#7. |
| `encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes` | CBC с PKCS#7. |
| `decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes` | CBC с проверкой PKCS#7. |
| `encrypt_cfb(plaintext: bytes, key: bytes, iv: bytes) -> bytes` | CFB-128. |
| `decrypt_cfb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes` | CFB-128. |
| `encrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes` | OFB. |
| `decrypt_ofb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes` | OFB. |
| `encrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes` | CTR со 128-битным начальным счётчиком big-endian. |
| `decrypt_ctr(ciphertext: bytes, key: bytes, iv: bytes) -> bytes` | CTR с тем же IV. |

Ключ и IV строго по 16 байт. Результат — байты шифротекста или открытого текста.
API оставляет IV отдельно. CLI записывает его перед шифротекстом CBC, CFB,
OFB и CTR. Неверный ключ вызывает `InvalidKeyError`, неверный IV или
исчерпание счётчика — `CryptoCoreError`. В ECB/CBC неправильная длина
дешифруемого сообщения вызывает `InvalidCiphertextError`, неправильное
дополнение — `InvalidPaddingError`. CFB/OFB/CTR сохраняют длину данных.
Эти режимы не аутентифицируют данные. Не повторяйте потоки счётчиков под тем
же ключом. Для CBC/CFB нужны свежие непредсказуемые IV.

~~~python
from cryptocore import encrypt_cbc, decrypt_cbc, generate_random_bytes

key, iv = generate_random_bytes(16), generate_random_bytes(16)
assert decrypt_cbc(encrypt_cbc(b"demo", key, iv), key, iv) == b"demo"
~~~

## `cryptocore.modes.gcm` и `cryptocore.aead`

GCM использует 16-байтный AES-ключ, непустой nonce, полный тег 16 байт и
дополнительные аутентифицируемые данные `aad`. AAD должен совпадать при обеих
операциях. Для файлов длина nonce всегда 12 байт. При шифровании одним
ключом nonce должен быть уникальным. Неверный размер ключа даёт
`InvalidKeyError`. Повреждённый или усечённый контейнер и несовпадение тега
дают `AuthenticationError`. Недопустимые параметры, порядок операций и
превышение размеров дают `CryptoCoreError`.

| Сигнатура | Назначение и формат |
| --- | --- |
| `encrypt_gcm(plaintext: bytes, key: bytes, nonce: bytes, aad: AADSource = b"") -> bytes` | Возвращает шифротекст и тег. Nonce передаётся отдельно. |
| `decrypt_gcm(data: bytes, key: bytes, nonce: bytes, aad: AADSource = b"") -> bytes` | Проверяет тег перед возвратом открытого текста. |
| `GCM(key: bytes, nonce: Optional[bytes] = None)` | Хранит ключ и последний nonce. Явный nonce можно использовать для шифрования экземпляром лишь один раз. |
| `GCM.encrypt(plaintext: bytes, aad: AADSource = b"") -> bytes` | Возвращает `nonce ‖ ciphertext ‖ tag`. В автоматическом режиме каждый вызов получает случайный 12-байтный nonce. |
| `GCM.decrypt(data: bytes, aad: AADSource = b"") -> bytes` | Читает nonce из контейнера и проверяет тег. При наличии явного nonce сверяет его с заголовком. |
| `encrypt_gcm_stream(source: BinaryIO, destination: BinaryIO, key: bytes, nonce: bytes, aad: AADSource = b"", chunk_size: int = 8192) -> None` | Читает поток порциями и записывает файловый контейнер GCM. |
| `decrypt_gcm_stream(source: BinaryIO, destination: BinaryIO, key: bytes, nonce: Optional[bytes] = None, aad: AADSource = b"", chunk_size: int = 8192) -> None` | Если nonce указан, ожидает `ciphertext ‖ tag`, иначе полный контейнер. Использует временный снимок шифротекста и пишет открытые данные после проверки. |
| `process_gcm_file(input_path: Path, output_path: Path, key: bytes, encrypting: bool, aad: AADSource = b"", nonce: Optional[bytes] = None, before_commit: Optional[Callable[[], None]] = None) -> None` | Генерирует nonce, если он не задан для шифрования. Публикует результат через атомарную замену после `before_commit`. |

`chunk_size` — положительное целое. Потоковые операции оставляют
переданные потоки открытыми. Возможен `OSError` при работе с файлами.
При ошибке до атомарной замены старый выходной файл сохраняется.
Для потоковой расшифровки нужен временный диск под копию шифротекста.

~~~python
from io import BytesIO
from cryptocore import GCM, generate_random_bytes, encrypt_gcm_stream, decrypt_gcm_stream

key = generate_random_bytes(16)
packet = GCM(key).encrypt(b"demo", b"v1")
assert GCM(key).decrypt(packet, b"v1") == b"demo"
encoded, decoded = BytesIO(), BytesIO()
encrypt_gcm_stream(BytesIO(b"demo"), encoded, key, generate_random_bytes(12), b"v1")
decrypt_gcm_stream(BytesIO(encoded.getvalue()), decoded, key, aad=b"v1")
assert decoded.getvalue() == b"demo"
~~~

### Низкоуровневые компоненты GCM

| Сигнатура | Параметры, результат и ошибки |
| --- | --- |
| `iter_aad(source: AADSource) -> Iterator[bytes]` | Порции AAD, `CryptoCoreError` для неподдерживаемых источников и фрагментов. |
| `feed_aad(authenticator: GCMAuthenticator, aad: AADSource) -> None` | Передаёт AAD контексту по частям. |
| `GHASH(hash_key: int)` | Создаёт аккумулятор GF(2¹²⁸) из 128-битного подключа H. |
| `GHASH.multiply(value: int) -> int` | Умножает 128-битное значение на H. |
| `GHASH.update(data: bytes) -> None` | Добавляет данные, хранит неполный последний блок. |
| `GHASH.pad() -> None` | Дополняет буфер нулями до полного блока. |
| `GHASH.digest() -> bytes` | Состояние из 16 байт. Дополнение вызывается отдельно. |
| `GCMAuthenticator(key: bytes, nonce: bytes)` | Создаёт контекст вычисления GCM-тега. |
| `GCMAuthenticator.update_aad(data: bytes) -> None` | Принимает AAD до первого фрагмента шифротекста. |
| `GCMAuthenticator.update_ciphertext(data: bytes) -> None` | Принимает шифротекст после AAD, до вычисления тега. |
| `GCMAuthenticator.digest() -> bytes` | Завершает контекст и возвращает 16-байтный тег. Повторный вызов возвращает тот же тег. |
| `GCMAuthenticator.verify(tag: bytes) -> None` | Сравнивает тег, при несовпадении вызывает `AuthenticationError`. |
| `GCTR(cipher: EcbMode, initial: bytes)` | Принимает готовый объект AES-ECB и 16-байтное значение J₀. |
| `GCTR.transform(data: bytes) -> bytes` | Применяет CTR к очередному фрагменту. Превышение предела данных даёт `CryptoCoreError`. Сам по себе не проверяет тег. |

~~~python
from cryptocore import generate_random_bytes
from cryptocore.modes.gcm import GCMAuthenticator, feed_aad, encrypt_gcm

key, nonce = generate_random_bytes(16), generate_random_bytes(12)
packet = encrypt_gcm(b"demo", key, nonce, b"v1")
auth = GCMAuthenticator(key, nonce)
feed_aad(auth, [b"v", b"1"])
auth.update_ciphertext(packet[:-16])
auth.verify(packet[-16:])
~~~

### Encrypt-then-MAC и отдельные форматы CBC/CTR

| Сигнатура | Результат и параметры |
| --- | --- |
| `EncryptThenMAC(master_key: bytes, mode: str = "ctr")` | Разделяет 16-байтный ключ на ключи AES и HMAC. Режимы `ecb/cbc/cfb/ofb/ctr`. |
| `EncryptThenMAC.encrypt(plaintext: bytes, aad: AADSource = b"", iv: Optional[bytes] = None) -> bytes` | Возвращает контейнер CETM с заголовком, шифротекстом и 32-байтным тегом. IV размером 16 байт генерируется автоматически, если его не передали. ECB не принимает IV. |
| `EncryptThenMAC.decrypt(data: bytes, aad: AADSource = b"") -> bytes` | Проверяет тег и заголовок перед расшифровкой. |
| `encrypt_cbc_hmac(data: bytes, key: bytes, iv: bytes, aad: bytes = b"") -> bytes` | Возвращает контейнер CCBC, IV ровно 16 байт. |
| `decrypt_cbc_hmac(data: bytes, key: bytes, aad: bytes = b"") -> bytes` | Расшифровывает CCBC после проверки тега. |
| `encrypt_ctr_hmac(data: bytes, key: bytes, aad: bytes = b"", segment_size: int = 1048576) -> bytes` | Возвращает контейнер CCTR. Сегмент 1–67 108 864 байта, для каждого свой nonce. |
| `decrypt_ctr_hmac(data: bytes, key: bytes, aad: bytes = b"") -> bytes` | Проверяет заголовок и все теги, затем расшифровывает сегменты. |
| `transform_ctr_nonce(data: bytes, key: bytes, nonce: bytes, initial_counter: int = 0) -> bytes` | CTR с 12-байтным nonce и счётчиком 0…2³²−1. |
| `derive_keys(master_key: bytes, domain: bytes) -> tuple[bytes, bytes]` | В `cryptocore.authentication` получает пару ключей AES (16) и HMAC (32) со стабильными метками для существующих форматов. |

Конструкторы и функции требуют 16-байтный AES-ключ. Недопустимые
параметры и исчерпание счётчика дают `CryptoCoreError`. Несовпадение
тега, AAD, режима или формата вызывает `AuthenticationError`.

~~~python
from cryptocore import EncryptThenMAC, encrypt_ctr_hmac, decrypt_ctr_hmac, generate_random_bytes

key = generate_random_bytes(16)
scheme = EncryptThenMAC(key)
assert scheme.decrypt(scheme.encrypt(b"demo", b"v1"), b"v1") == b"demo"
assert decrypt_ctr_hmac(encrypt_ctr_hmac(b"demo", key, b"v1"), key, b"v1") == b"demo"
~~~

## `cryptocore.hashes`

| Сигнатура | Параметры, результат и ошибки |
| --- | --- |
| `SHA256(data: BytesLike = b"")`, `SHA3_256(data: BytesLike = b"")` | Создают SHA-256 или SHA3-256 с необязательными исходными данными. |
| `SHA256.update(data: BytesLike) -> SHA256`, `SHA3_256.update(data: BytesLike) -> SHA3_256` | Добавляют данные и возвращают тот же объект. Для неверного типа — `TypeError`. |
| `digest() -> bytes`, `hexdigest() -> str` | Методы обоих классов. 32 байта или 64 hex-символа, состояние сохраняется. |
| `hash(data: BytesLike) -> str` | Метод класса каждого хеша для однократного вычисления. |
| `SHA256.copy() -> SHA256` | Независимая копия состояния SHA-256. |
| `create_hash(algorithm: str) -> HashObject` | Создаёт объект по имени `sha256` или `sha3-256`. Иначе `ValueError`. |
| `hash_stream(stream: BinaryIO, algorithm: str, chunk_size: int = 8192) -> str` | В `cryptocore.hashes.file_hash` хеширует поток до EOF. Недопустимый размер чтения или алгоритм — `ValueError`, ошибки чтения — `OSError`. |
| `hash_file(path: Path, algorithm: str) -> str` | Возвращает hex-хеш файла. Ошибки ОС преобразует в `CryptoCoreError`. |

~~~python
from io import BytesIO
from cryptocore import SHA256, SHA3_256
from cryptocore.hashes.file_hash import hash_stream

assert SHA256(b"a").update(b"bc").hexdigest() == SHA256.hash(b"abc")
assert hash_stream(BytesIO(b"abc"), "sha3-256") == SHA3_256.hash(b"abc")
~~~

Хеш проверяет целостность, когда ожидаемое значение получено по доверенному
каналу. Для аутентификации используйте MAC с отдельным секретным ключом.

## `cryptocore.mac`

| Сигнатура | Параметры, результат и ошибки |
| --- | --- |
| `HMAC(key: BytesLike, hash_function: str = "sha256")` | Создаёт HMAC-SHA256. При другом алгоритме — `ValueError`. Небайтовый ключ даёт `TypeError`. |
| `CMAC(key: BytesLike)` | Создаёт AES-128-CMAC. Нужен ключ 16 байт, иначе `InvalidKeyError`. |
| `HMAC.update(data: BytesLike) -> HMAC`, `CMAC.update(data: BytesLike) -> CMAC` | Добавляют данные и возвращают контекст. Неверный тип — `TypeError`. |
| `digest() -> bytes`, `hexdigest() -> str` | Методы обоих контекстов. Полный тег (HMAC 32 байта, CMAC 16) или hex. |
| `compute(message: BytesLike) -> str` | Метод обоих классов. Независимый hex-тег, потоковое состояние сохраняется. |
| `HMAC.digest_message(message: BytesLike) -> bytes` | Независимый бинарный HMAC с переиспользованием подготовленных состояний. |
| `hmac_sha256(key: BytesLike, data: BytesLike) -> bytes`, `cmac_aes(key: BytesLike, data: BytesLike) -> bytes` | Однократные операции, возвращают полный бинарный тег. |
| `hmac_stream(stream: BinaryIO, key: bytes, chunk_size: int = 8192) -> str`, `cmac_stream(stream: BinaryIO, key: bytes, chunk_size: int = 8192) -> str` | Hex-тег бинарного потока. Неверный размер — `ValueError`, ошибки чтения — `OSError`. |
| `hmac_file(path: Path, key: bytes) -> str`, `cmac_file(path: Path, key: bytes) -> str` | Потоковый MAC файла. Ошибки файловых операций — `CryptoCoreError`. |
| `read_expected_hmac(path: Path) -> bytes`, `read_expected_cmac(path: Path) -> bytes` | Читают один полный hex-тег и необязательное имя файла. Ошибки чтения/формата — `CryptoCoreError`. |
| `verify_hmac(actual: str, expected: bytes) -> bool`, `verify_cmac(actual: str, expected: bytes) -> bool` | Сравнивают полный hex-тег с бинарным тегом через `compare_digest`. Неправильная длина или hex — `ValueError`. |

~~~python
from io import BytesIO
from cryptocore import generate_random_bytes
from cryptocore.mac import HMAC, CMAC, hmac_stream, verify_hmac, verify_cmac

mac_key = generate_random_bytes(32)
tag = HMAC(mac_key).update(b"demo").digest()
assert verify_hmac(hmac_stream(BytesIO(b"demo"), mac_key), tag)
cmac = CMAC(generate_random_bytes(16))
assert verify_cmac(cmac.compute(b"demo"), cmac.update(b"demo").digest())
~~~

## `cryptocore.kdf`

| Сигнатура | Параметры, результат и ошибки |
| --- | --- |
| `pbkdf2_hmac_sha256(password: Union[str, BytesLike], salt: BytesLike, iterations: int = 100000, dklen: int = 32) -> bytes` | Пароль-строка кодируется UTF-8. Salt передаётся байтами. Нужны положительные целые итерации и длина до 32·(2³²−1). Ошибки типа — `TypeError`, диапазона — `ValueError`. |
| `derive_key(master_key: bytes, context: str, length: int = 32) -> bytes` | Контекст — непустая метка UTF-8, мастер-ключ непустой. HMAC(master, context ‖ UINT32_BE(i)), счётчик с 1. Те же ошибки типов и длины. Формула спринта 7. |

Пользуйтесь случайной солью и сохраняйте параметры KDF для последующего
воспроизведения. Назначайте отдельный контекст каждому назначению ключа.

~~~python
from cryptocore import derive_key, generate_random_bytes, pbkdf2_hmac_sha256

salt = generate_random_bytes(16)
master = pbkdf2_hmac_sha256("учебный пароль", salt, iterations=10_000)
file_key = derive_key(master, "demo/file", 16)
mac_key = derive_key(master, "demo/mac", 32)
~~~

## `cryptocore.csprng`

| Сигнатура | Назначение и ошибки |
| --- | --- |
| `generate_random_bytes(num_bytes: int) -> bytes` | Возвращает байты из `os.urandom`. Для нецелого типа — `TypeError`, отрицательного числа — `ValueError`, отказа или неверного вывода источника — `CryptoCoreError`. |
| `is_weak_aes_key(key: bytes) -> bool` | Для 16 байт выявляет простые шаблоны, для другой длины возвращает `False`. Это эвристика. |
| `sample_entropy(data: bytes) -> float` | Энтропия наблюдаемого распределения в битах на байт (0–8). Пустая выборка даёт `ValueError`. |

~~~python
from cryptocore.csprng import generate_random_bytes, sample_entropy

sample = generate_random_bytes(4096)
assert len(sample) == 4096
assert 0 <= sample_entropy(sample) <= 8
~~~

## Файловые функции и ошибки

| Модуль и сигнатура | Контракт |
| --- | --- |
| `file_io.read_binary_file(path: Path) -> bytes` | Читает файл целиком. |
| `file_io.write_binary_file(path: Path, data: bytes) -> None` | Записывает байты с заменой содержимого. |
| `file_io.write_text_file(path: Path, text: str) -> None` | Пишет UTF-8, сохраняя переданные переводы строк. |
| `key_files.save_key_file(path: Path, key: bytes) -> None` | Создаёт новый защищённый файл AES-ключа, 32 hex-символа и LF. |
| `key_files.save_binary_key_file(path: Path, key: bytes) -> None` | Создаёт новый защищённый файл с непустыми байтами ключа. |
| `key_files.load_key_file(path: Path) -> bytes` | Читает hex-формат AES-128. Проверяет тип файла и в POSIX отклоняет открытые права. |
| `cli.build_parser() -> argparse.ArgumentParser`, `cli.build_digest_parser() -> argparse.ArgumentParser`, `cli.build_derive_parser() -> argparse.ArgumentParser` | Создают парсеры операций AES, хешей/MAC и KDF. |
| `cli.run(args: argparse.Namespace) -> Path` | По разобранным и проверенным аргументам выполняет операцию AES и возвращает путь результата. |
| `cli.run_digest(args: argparse.Namespace) -> Optional[Path]` | Выполняет хеширование или MAC, возвращает путь файла либо `None` для stdout или проверки. |
| `cli.run_derive(args: argparse.Namespace) -> None` | Выводит ключ и соль и при наличии `--output` сохраняет ключ. |
| `cli.main(argv: Optional[Sequence[str]] = None) -> int` | Точка входа CLI. Возвращает 0/1/2, разбор аргументов может вызвать `SystemExit`. |
| `cli.RussianArgumentParser(*args, **kwargs)` | Подкласс `argparse.ArgumentParser` с теми же параметрами конструктора. `format_help() -> str` возвращает справку, `error(message: str) -> None` пишет сообщение в stderr и вызывает `SystemExit(2)`. |

Ошибки файловых операций этих функций дают `CryptoCoreError`. Классы
`InvalidKeyError`, `InvalidCiphertextError`, `InvalidPaddingError` и
`AuthenticationError` из `cryptocore.errors` наследуют `CryptoCoreError`.
`save_key_file` проверяет 16-байтный ключ. Обе функции сохранения требуют
нового пути.

~~~python
from cryptocore.cli import build_derive_parser

parser = build_derive_parser()
assert parser.parse_args(["--password", "example", "--length", "16"]).length == 16
~~~

`run*` предназначены для аргументов после всех проверок соответствующей
ветки `main`. Они могут передавать вызывающему исключения файловых операций,
валидации ключей или аутентификации. Для обычного программного вызова
используйте функции соответствующего модуля или `main(argv)`. Парсеры
возвращают русскоязычные ошибки через `RussianArgumentParser`.

~~~python
from pathlib import Path
from tempfile import TemporaryDirectory
from cryptocore import generate_random_bytes
from cryptocore.key_files import save_key_file, load_key_file

with TemporaryDirectory() as directory:
    path = Path(directory) / "demo.key"
    save_key_file(path, generate_random_bytes(16))
    assert len(load_key_file(path)) == 16
~~~

Модуль `cryptocore.kdf.passwords` обслуживает CLI и предоставляет
`read_password(args: argparse.Namespace) -> bytearray` для чтения
выбранного источника и `wipe(buffer: bytearray) -> None` для перезаписи
его содержимого. Отсутствие источника в ОС и ошибка чтения дают
`CryptoCoreError`. `kdf.pbkdf2.validate_length(length: int) -> None`
проверяет диапазон длины, а `kdf.pbkdf2.as_bytes(value, name: str) -> bytes`
нормализует байтовый ввод. Они сообщают об ошибках через `ValueError`
и `TypeError` соответственно.

~~~python
from cryptocore.kdf.passwords import wipe

buffer = bytearray(b"example")
try:
    assert len(buffer) == 7
finally:
    wipe(buffer)
assert buffer == bytes(7)
~~~

## Зависимости модулей

~~~mermaid
flowchart TD
    CLI["CLI"] --> AEAD["AEAD и файловый GCM"]
    CLI --> Hash["SHA-256 и SHA3-256"]
    CLI --> MAC["HMAC и CMAC"]
    CLI --> KDF["PBKDF2 и иерархия ключей"]
    CLI --> Files["Файлы ключей, ввод и вывод"]
    AEAD --> Modes["Режимы AES"]
    AEAD --> MAC
    AEAD --> RNG["Системный CSPRNG"]
    Modes --> AES["PyCryptodome AES"]
    MAC --> Hash
    MAC --> AES
    KDF --> MAC
~~~
