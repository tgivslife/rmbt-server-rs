#!/usr/bin/env bash
# Collects the licenses of all libraries that are a part of the program, one folder for each. Fails if
# one has no license file. To run in the project after a build: licenses.sh <target> <new folder>
set -euo pipefail

target=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)

cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$out/rust-standard-library.html"

libraries=$(cargo tree --color never --locked -e normal,no-proc-macro --target "$target" --prefix none |
  sed 's/ (.*//; s/ v/-/' | grep -v '^rmbt-server-' | sort -u)

cd "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/
while read -r library; do
  mkdir "$out/$library"
  (cd "$library" && find . -type f -regextype posix-extended \
    -iregex '.*/(license|licence|unlicense|copying|copyright|notice)[^/]*' \
    -exec cp --parents -t "$out/$library" {} +)
  if [ -z "$(ls "$out/$library")" ]; then
    echo "$library has no license file" >&2
    exit 1
  fi
done <<< "$libraries"
