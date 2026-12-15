"""Измерить пропускную способность AES-128, SHA-256 и SHA3-256."""

import hashlib
import json
from pathlib import Path
import platform
import sys
from time import perf_counter

from cryptocore import decrypt_ecb, decrypt_gcm, encrypt_ecb, encrypt_gcm
from cryptocore.cli import RussianArgumentParser, _derive_integer
from cryptocore.hashes import create_hash
from cryptocore.modes.feedback import MODES


def main() -> int:
    """Запустить бенчмарк на публичных данных и проверить каждый результат."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = RussianArgumentParser(description=__doc__)
    parser.add_argument("--mib", type=_derive_integer, default=1, help="размер входа в МиБ")
    parser.add_argument("--report", type=Path, help="выходной JSON-отчёт")
    args = parser.parse_args()
    data = bytes(range(256)) * (4096 * args.mib)
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes(range(16))
    result = []

    def measure(algorithm, operation, function, payload, *params):
        start = perf_counter()
        output = function(payload, *params)
        seconds = perf_counter() - start
        rate = args.mib / seconds
        result.append(dict(algorithm=algorithm, operation=operation,
                           seconds=round(seconds, 6), mib_per_second=round(rate, 3)))
        print(f"{algorithm:10} {operation:16} {seconds:.4f} s  {rate:.3f} MiB/s", flush=True)
        return output

    for mode, (encrypt, decrypt) in {"ecb": (encrypt_ecb, decrypt_ecb),
                                    **MODES, "gcm": (encrypt_gcm, decrypt_gcm)}.items():
        params = (key,) if mode == "ecb" else (key, iv[:12] if mode == "gcm" else iv)
        ciphertext = measure(mode, "шифрование", encrypt, data, *params)
        if measure(mode, "расшифрование", decrypt, ciphertext, *params) != data:
            raise RuntimeError(f"расшифрование {mode} не вернуло исходные данные")
    for name in ("sha256", "sha3-256"):
        hasher = create_hash(name)
        digest = measure(name, "хеширование", lambda payload: hasher.update(payload).digest(), data)
        if digest != hashlib.new(name.replace("sha3-", "sha3_"), data).digest():
            raise RuntimeError(f"хеш {name} не совпал с эталоном")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        report = {"python": platform.python_version(), "platform": platform.platform(),
                  "input_bytes": len(data), "results": result}
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
