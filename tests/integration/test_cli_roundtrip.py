"""Поддерживаемые команды в отдельных процессах и при вызове main."""

import contextlib
from hashlib import sha256
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from cryptocore.cli import main
from tests.test_digest_cli import find_openssl


KEY = "2b7e151628aed2a6abf7158809cf4f3c"
MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm", "cbc-hmac", "ctr-hmac")
AEAD = ("gcm", "etm", "cbc-hmac", "ctr-hmac")
MESSAGE = bytes(range(256)) + b"\x00\xff"


class CliRoundTripTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source.bin"
        self.source.write_bytes(MESSAGE)
        self.encrypted = self.root / "encrypted.bin"
        self.restored = self.root / "restored.bin"

    def cli(self, arguments, as_process):
        if as_process:
            result = subprocess.run(
                [sys.executable, "-m", "cryptocore", *arguments],
                capture_output=True, encoding="utf-8", timeout=30, check=False,
            )
            return result.returncode, result.stdout, result.stderr
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(arguments)
        return code, out.getvalue(), err.getvalue()

    def test_roundtrip_all_modes_and_aad_failures(self):
        for as_process in (False, True):
            for mode in MODES:
                with self.subTest(mode=mode, subprocess=as_process):
                    base = ["--algorithm", "aes", "--mode", mode, "--key", KEY]
                    associated = ["--aad", "ab01"] if mode in AEAD else []
                    if mode == "etm":
                        base += ["--etm-mode", "cbc"]
                    options = ["--ctr-segment-size", "17"] if mode == "ctr-hmac" else []
                    code, _, errors = self.cli(
                        base + associated + options + ["--encrypt", "--input", str(self.source),
                                                       "--output", str(self.encrypted)], as_process,
                    )
                    self.assertEqual(code, 0, errors)
                    decrypt = base + ["--decrypt", "--input", str(self.encrypted),
                                      "--output", str(self.restored)]
                    code, _, errors = self.cli(decrypt + associated, as_process)
                    self.assertEqual(code, 0, errors)
                    self.assertEqual(self.restored.read_bytes(), MESSAGE)
                    if mode in AEAD:
                        self.restored.write_bytes(b"keep")
                        code, out, _ = self.cli(decrypt + ["--aad", "ab02"], as_process)
                        self.assertEqual((code, out), (1, ""))
                        self.assertEqual(self.restored.read_bytes(), b"keep")

    def test_hash_and_hmac_and_cmac_and_derive(self):
        for as_process in (False, True):
            with self.subTest(subprocess=as_process):
                digest = ["dgst", "--input", str(self.source)]
                code, out, errors = self.cli(digest + ["--algorithm", "sha256"], as_process)
                self.assertEqual(code, 0, errors)
                self.assertEqual(out.split()[0], sha256(MESSAGE).hexdigest())
                for algorithm in ("hmac", "cmac"):
                    tag = self.root / "tag.txt"
                    mac = digest + ["--" + algorithm, "--key", KEY]
                    code, _, errors = self.cli(mac + ["--output", str(tag)], as_process)
                    self.assertEqual(code, 0, errors)
                    code, _, errors = self.cli(mac + ["--verify", str(tag)], as_process)
                    self.assertEqual(code, 0, errors)
                    invalid_key = mac[:-1] + ["01" * 16]
                    code, out, _ = self.cli(invalid_key + ["--verify", str(tag)], as_process)
                    self.assertEqual((code, out), (1, ""))
                code, out, errors = self.cli(
                    ["derive", "--password", "password", "--salt", "73616c74",
                     "--iterations", "1", "--length", "16"], as_process,
                )
                self.assertEqual(code, 0, errors)
                self.assertEqual(out.strip(), "120fb6cffcf8b32c43e7225256c4f837  73616c74")

    def test_sha256sum_verifies_crypto_core_digest_file(self):
        bundled = Path("C:/Program Files/Git/usr/bin/sha256sum.exe")
        sha256sum = shutil.which("sha256sum") or (str(bundled) if bundled.is_file() else None)
        if not sha256sum:
            self.skipTest("утилита sha256sum не найдена")
        digest = self.root / "checksums.txt"
        result = subprocess.run(
            [sys.executable, "-m", "cryptocore", "dgst", "--algorithm", "sha256",
             "--input", self.source.name, "--output", digest.name],
            cwd=self.root, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        subprocess.run([sha256sum, "--check", digest.name], cwd=self.root,
                       capture_output=True, timeout=30, check=True)
        self.source.write_bytes(b"changed")
        invalid = subprocess.run([sha256sum, "--check", digest.name], cwd=self.root,
                                 capture_output=True, timeout=30, check=False)
        self.assertEqual(invalid.returncode, 1)

    def test_openssl_ecb_both_directions(self):
        openssl = find_openssl()
        if not openssl:
            self.skipTest("OpenSSL не найден")
        args = ["--algorithm", "aes", "--mode", "ecb", "--key", KEY]
        command = [openssl, "enc", "-aes-128-ecb", "-K", KEY]
        code, _, errors = self.cli(args + ["--encrypt", "--input", str(self.source),
                                           "--output", str(self.encrypted)], True)
        self.assertEqual(code, 0, errors)
        decrypted = subprocess.run(command + ["-d"], input=self.encrypted.read_bytes(),
                                   capture_output=True, timeout=30, check=True)
        self.assertEqual(decrypted.stdout, MESSAGE)
        reference = subprocess.run(command, input=MESSAGE, capture_output=True, timeout=30, check=True)
        self.encrypted.write_bytes(reference.stdout)
        code, _, errors = self.cli(args + ["--decrypt", "--input", str(self.encrypted),
                                           "--output", str(self.restored)], True)
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.restored.read_bytes(), MESSAGE)
