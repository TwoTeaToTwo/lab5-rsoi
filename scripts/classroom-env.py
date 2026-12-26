"""Pass test settings across the legacy Classroom runner's environment filter."""

import argparse
import json
import os
import subprocess
from pathlib import Path

VARIABLES = ("BASE_URL", "AUTH0_CLIENT_SECRET", "AUTH0_TEST_USERNAME", "AUTH0_TEST_PASSWORD")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run", "cleanup"))
    parser.add_argument("variant", nargs="?", default="v1", choices=("v1", "v2", "v3", "v4"))
    args = parser.parse_args()
    # HOME is one of the few variables retained by education/autograding@v1.
    path = Path.home() / ".lab5-classroom-env.json"
    if args.command == "cleanup":
        path.unlink(missing_ok=True)
        return 0
    if args.command == "prepare":
        values = {name: os.environ.get(name, "") for name in VARIABLES}
        for name, value in values.items():
            if not value:
                raise SystemExit(f"{name} is required for Classroom tests")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w") as stream:
                json.dump(values, stream)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return 0
    if not path.is_file():
        raise SystemExit("Classroom test settings are missing; run the prepare step first")
    try:
        values = json.loads(path.read_text())
    finally:
        # Remove credentials before starting tests, including when tests fail.
        path.unlink(missing_ok=True)
    if not isinstance(values, dict) or set(values) != set(VARIABLES):
        raise SystemExit("Invalid Classroom test settings")
    if any(not isinstance(value, str) or not value for value in values.values()):
        raise SystemExit("Invalid Classroom test settings")
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        ["bash", str(root / "scripts/test-script.sh"), args.variant],
        cwd=root,
        env={**os.environ, **values},
        check=False,
    )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
