"""Коды ошибок, обработка проблем ОС и защитные проверки аргументов."""

import contextlib
import errno
import io
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptocore.cli import main
from cryptocore.errors import InvalidKeyError


AES = ["--algorithm", "aes", "--input", "source.bin"]
KEY = "2b7e151628aed2a6abf7158809cf4f3c"
DGST = ["dgst", "--input", "source.bin"]
DERIVE = ["derive", "--password", "test", "--iterations", "1"]


class CliValidationTests(unittest.TestCase):
    def test_parser_restrictions_and_excessive_segment_size(self):
        cases = (
            (DGST, "обязательные аргументы"),
            (DGST + ["--algorithm", "aes"], "необходимо указать --cmac"),
            (DGST + ["--cmac"], "необходимо указать --key"),
            (DGST + ["--hmac"], "необходимо указать --key"),
            (DGST + ["--algorithm", "sha256", "--key", "00"], "только вместе"),
            (DGST + ["--algorithm", "sha256", "--verify", "tag"], "только вместе"),
            (AES + ["--mode", "ecb", "--decrypt"], "необходимо указать --key"),
            (AES + ["--mode", "ecb", "--encrypt", "--aad", "00"], "--aad разрешён"),
            (AES + ["--mode", "cbc", "--encrypt", "--aad-file", "aad"], "--aad-file разрешён"),
            (AES + ["--mode", "cbc", "--encrypt", "--etm-mode", "ctr"], "--etm-mode разрешён"),
            (AES + ["--mode", "gcm", "--encrypt", "--ctr-segment-size", "10"], "--ctr-segment-size разрешён"),
            (AES + ["--mode", "ctr-hmac", "--encrypt", "--ctr-segment-size", "9" * 5000], "размер сегмента"),
            (AES + ["--mode", "ctr-hmac", "--decrypt", "--key", KEY, "--ctr-segment-size", "10"],
             "--ctr-segment-size разрешён"),
            (AES + ["--mode", "etm", "--decrypt", "--key", KEY, "--iv", "00" * 16], "должен считываться"),
            (AES + ["--mode", "gcm", "--decrypt", "--key", KEY, "--iv", "00" * 16], "12 байт"),
            (AES + ["--mode", "ecb", "--encrypt", "--key", "00 " * 10 + "00"], "ровно в 16 байт"),
            (["derive", "--password-env", "BAD=NAME"], "некорректное имя"),
            (["derive", "--password-file"], "ожидалось одно значение"),
        )
        for args, message in cases:
            with self.subTest(message=message):
                with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                    main(args)
                self.assertEqual(exc.exception.code, 2)
                self.assertIn(message, err.getvalue())

    def test_runtime_failures_have_stable_exit_codes(self):
        cases = (
            ("run_derive", DERIVE, MemoryError(), 1, "недостаточно памяти"),
            ("run_derive", DERIVE, OSError(), 1, "файловую операцию"),
            ("run_digest", DGST + ["--algorithm", "sha256"], OSError(), 1, "файловой системы"),
            ("run_digest", DGST + ["--algorithm", "sha256"], PermissionError(errno.EACCES, "", "source.bin"),
             1, "source.bin"),
            ("run", AES + ["--mode", "ecb", "--encrypt"], OSError(), 1, "файловой системы"),
            ("run", AES + ["--mode", "ecb", "--encrypt"], PermissionError(errno.EACCES, "", "source.bin"),
             1, "source.bin"),
            ("run", AES + ["--mode", "ecb", "--encrypt"], InvalidKeyError("неверный ключ"), 2, "неверный ключ"),
        )
        for function, args, failure, code, message in cases:
            with self.subTest(function=function, failure=type(failure).__name__):
                with patch("cryptocore.cli." + function, side_effect=failure):
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        self.assertEqual(main(args), code)
                self.assertIn(message, err.getvalue())

    def test_module_entry_point_uses_sys_argv(self):
        with patch.object(sys, "argv", ["cryptocore", "--help"]):
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as exc:
                runpy.run_module("cryptocore", run_name="__main__")
        self.assertEqual(exc.exception.code, 0)
        self.assertIn("cryptocore derive --help", out.getvalue())

    def test_mac_from_binary_stdin_with_explicit_algorithm(self):
        for flag, algorithm in (("--hmac", "sha256"), ("--cmac", "aes")):
            with self.subTest(flag=flag), patch.object(sys, "stdin", io.BytesIO(b"data")):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(["dgst", "--input", "-", flag, "--algorithm", algorithm,
                                           "--key", KEY]), 0)
                self.assertTrue(out.getvalue().endswith(" -\n"))

    def test_default_destination_and_generated_key(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "message"
            source.write_bytes(b"data")
            output = source.with_suffix(".enc")
            base = ["--algorithm", "aes", "--mode", "ecb"]
            key_file = Path(directory) / "test.key"
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(main(base + ["--encrypt", "--input", str(source),
                                              "--save-key", str(key_file)]), 0)
            self.assertEqual(stream.getvalue(), "")
            self.assertEqual(main(base + ["--decrypt", "--input", str(output),
                                          "--key-file", str(key_file)]), 0)
            self.assertEqual(output.with_suffix(".enc.dec").read_bytes(), b"data")

    def test_etm_aad_file_and_output_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "plain"
            source.write_bytes(b"abc")
            aad = root / "aad"
            aad.write_bytes(b"metadata")
            base = ["--algorithm", "aes", "--mode", "etm", "--key", KEY,
                    "--aad-file", str(aad), "--input", str(source), "--encrypt"]
            self.assertEqual(main(base + ["--output", str(root / "encrypted")]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(base + ["--output", str(aad)]), 1)
            self.assertEqual(aad.read_bytes(), b"metadata")
