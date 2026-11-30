"""Run the chaincode tests in a temporary copy of the Go module."""

from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


def main() -> int:
    tests = Path(__file__).resolve().parent
    chaincode = tests.parents[1] / "chaincode"

    # Go package main tests need to be compiled alongside the chaincode source.
    with TemporaryDirectory(prefix="dacf-chaincode-test-") as temp_dir:
        module = Path(temp_dir)
        for source in (*chaincode.glob("*.go"), chaincode / "go.mod", chaincode / "go.sum",
                       *tests.glob("*_test.go")):
            shutil.copy2(source, module)
        shutil.copytree(chaincode / "vendor", module / "vendor")
        return subprocess.run(["go", "test", "-mod=vendor", "./...", *sys.argv[1:]], cwd=module).returncode


if __name__ == "__main__":
    raise SystemExit(main())
