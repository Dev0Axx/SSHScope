#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ! $1 =~ ^[[:alnum:].+_-]+$ ]]; then
    printf 'Usage: %s VERSION x86_64|aarch64 OUTPUT_DIRECTORY\n' "${0##*/}" >&2
    exit 2
fi
version=$1
case $2 in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) printf 'Unsupported release architecture: %s\n' "$2" >&2; exit 2 ;;
esac
mkdir -p -- "$3"
output=$(cd -- "$3" && pwd)
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$repo"

npm --prefix frontend ci
npm --prefix frontend run build
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 GOARM64=v8.0 \
    go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -X sshscope/internal/buildinfo.version=$version" \
    -o "$output/sshscope" ./cmd/sshscope
printf 'Release binary: %s\n' "$output/sshscope"
