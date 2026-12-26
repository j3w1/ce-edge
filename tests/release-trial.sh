#!/bin/bash
# On a hosted runner only. Run the package with no host mounts or network.
set -euo pipefail
sha=$1
version=$2
previous=${3:-}
if [[ -z "$previous" ]]; then
    previous=0.0.1
    echo "No previous release yet. Building a synthetic $previous."
    python3 tools/build-release.py "$sha" "$previous"
fi
context=$(mktemp -d)
cp "ce-edge-$previous.tar.gz" "ce-edge-$version.tar.gz" "$context/"
cp tests/release_{trial,interrupt}.py tests/release-systemctl "$context/"
docker build -f tests/release.Dockerfile -t ce-edge-trial "$context"
docker run --rm --network none ce-edge-trial python3 -I -B -u release_trial.py "$sha" "$version" "$previous"
