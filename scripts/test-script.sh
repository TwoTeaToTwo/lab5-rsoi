#!/usr/bin/env bash
set -euo pipefail
variant=${1:-${VARIANT:-v1}}
: "${BASE_URL:?BASE_URL is required}"
: "${AUTH0_CLIENT_SECRET:?AUTH0_CLIENT_SECRET is required}"
: "${AUTH0_TEST_USERNAME:?AUTH0_TEST_USERNAME is required}"
: "${AUTH0_TEST_PASSWORD:?AUTH0_TEST_PASSWORD is required}"
private_dir=$(mktemp -d)
trap 'rm -rf "$private_dir"' EXIT
export NEWMAN_PRIVATE_ENV="$private_dir/environment.json"
python3 - "$variant" <<'PYTHON'
import json, os, sys
from pathlib import Path
source = json.loads(Path(sys.argv[1], "postman/environment.json").read_text())
values = {"serviceUrl": os.environ["BASE_URL"], "username": os.environ["AUTH0_TEST_USERNAME"],
          "password": os.environ["AUTH0_TEST_PASSWORD"], "clientSecret": os.environ["AUTH0_CLIENT_SECRET"]}
for item in source["values"]:
    if item["key"] in values:
        item["value"] = values[item["key"]]
path = Path(os.environ["NEWMAN_PRIVATE_ENV"])
path.touch(mode=0o600)
path.write_text(json.dumps(source))
PYTHON
newman run "$variant/postman/collection.json" --environment "$NEWMAN_PRIVATE_ENV" --delay-request 100
