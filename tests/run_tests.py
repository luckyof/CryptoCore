"""Запуск тестов, измерение покрытия и отдельная проверка большого файла."""

import argparse
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    """Вернуть 1 при падении теста или невыполнении порогов покрытия."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--coverage", action="store_true", help="измерить покрытие строк и ветвлений")
    mode.add_argument("--large", action="store_true", help="проверить файл больше 1 ГиБ в Linux")
    args = parser.parse_args()

    measurement = None
    if args.coverage:
        try:
            import coverage
        except ImportError:
            parser.error('установите зависимости тестирования: python -m pip install -e ".[test]"')
        (ROOT / "build").mkdir(exist_ok=True)
        measurement = coverage.Coverage(
            source=["cryptocore"], branch=True, data_file=str(ROOT / "build" / ".coverage"),
        )
        measurement.start()

    loader = unittest.TestLoader()
    try:
        if args.large:
            if not sys.platform.startswith("linux"):
                parser.error("для ограничения адресного пространства нужен Linux/WSL")
            suite = loader.loadTestsFromName("tests.integration.large_file")
        else:
            suite = loader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    finally:
        if measurement is not None:
            measurement.stop()
            measurement.save()
    if result.testsRun == 0 or not result.wasSuccessful():
        return 1
    if measurement is None:
        return 0

    import json

    measurement.report(show_missing=True, precision=2)
    report_path = ROOT / "build" / "coverage.json"
    measurement.json_report(outfile=str(report_path))
    totals = json.loads(report_path.read_text(encoding="utf-8"))["totals"]
    lines = 100 * totals["covered_lines"] / totals["num_statements"]
    branches = 100 * totals["covered_branches"] / totals["num_branches"]
    print(f"Покрытие строк: {lines:.2f}%; ветвлений: {branches:.2f}%")
    if min(lines, branches) <= 90:
        print("Покрытие строк и ветвлений должно превышать 90%.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
