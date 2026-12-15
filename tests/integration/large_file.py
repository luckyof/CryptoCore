"""Отдельный прогон CMAC файла больше 1 ГиБ с ограничением памяти Linux."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from Crypto.Cipher import AES
from Crypto.Hash import CMAC as ReferenceCMAC


FILE_SIZE = (1 << 30) + 17
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def digest_with_memory_limit(path: Path) -> None:
    """Вычислить CMAC при 16 МиБ дополнительных адресов."""
    import resource

    from cryptocore.mac import cmac_file

    pages = int(Path("/proc/self/statm").read_text().split()[0])
    limit = pages * os.sysconf("SC_PAGE_SIZE") + 16 * (1 << 20)
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    try:
        path.read_bytes()
    except MemoryError:
        pass
    else:
        raise AssertionError("полное чтение файла должно превышать лимит памяти")
    print(cmac_file(path, KEY))


@unittest.skipUnless(sys.platform.startswith("linux"), "нужен Linux/WSL")
class GigabyteCmacTests(unittest.TestCase):
    def test_sparse_file_under_address_space_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.bin"
            with path.open("wb") as stream:
                stream.truncate(FILE_SIZE)
            self.assertEqual(path.stat().st_size, FILE_SIZE)

            reference = ReferenceCMAC.new(KEY, ciphermod=AES)
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(1 << 20)
                    if not chunk:
                        break
                    reference.update(chunk)
            result = subprocess.run(
                [sys.executable, "-m", "tests.integration.large_file", str(path)],
                capture_output=True, text=True, timeout=900, check=True,
            )
            self.assertEqual(result.stdout.strip(), reference.hexdigest())


if __name__ == "__main__":
    digest_with_memory_limit(Path(sys.argv[1]))
