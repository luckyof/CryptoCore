"""Проверка перевода ошибок файловых операций в исключения CryptoCore."""

from pathlib import Path
import unittest
from unittest.mock import patch

from cryptocore.errors import CryptoCoreError
from cryptocore.file_io import read_binary_file, write_binary_file, write_text_file
from cryptocore.hashes.file_hash import hash_file
from cryptocore.mac import cmac_file, hmac_file


class FileErrorTests(unittest.TestCase):
    def test_read_and_write_error_types(self):
        path = Path("directory/file")
        operations = (
            (read_binary_file, (path,)), (write_binary_file, (path, b"data")),
            (write_text_file, (path, "данные")), (hash_file, (path, "sha256")),
            (hmac_file, (path, b"test key")), (cmac_file, (path, bytes(16))),
        )
        for operation, arguments in operations:
            for error, message in ((FileNotFoundError, "не найден"),
                                   (IsADirectoryError, "указан каталог"),
                                   (PermissionError, "нет прав"),
                                   (OSError, "не удалось")):
                with self.subTest(operation=operation.__name__, error=error.__name__):
                    with patch.object(Path, "open", side_effect=error("ошибка ОС")):
                        with self.assertRaisesRegex(CryptoCoreError, message) as raised:
                            operation(*arguments)
                    self.assertIsInstance(raised.exception.__cause__, error)
