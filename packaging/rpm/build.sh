#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022

fail() {
    printf 'SSHScope RPM: %s\n' "$*" >&2
    exit 1
}

if [[ $# != 3 ]]; then
    printf 'Usage: %s x86_64|aarch64 BINARY RPMBUILD_DIRECTORY\n' "${0##*/}" >&2
    exit 2
fi
case $1 in
    x86_64) machine='Advanced Micro Devices X86-64' ;;
    aarch64) machine='AArch64' ;;
    *) fail "unsupported architecture: $1" ;;
esac
arch=$1
binary=$2
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
version=0.1.1

[[ -s $repo/LICENSE && -s $repo/THIRD_PARTY_NOTICES ]] ||
    fail 'LICENSE and THIRD_PARTY_NOTICES are required for release builds'
defines=()
if [[ -n ${SSHSCOPE_RPM_RELEASE-} ]]; then
    [[ $SSHSCOPE_RPM_RELEASE =~ ^[1-9][0-9]*$ ]] || fail 'invalid SSHSCOPE_RPM_RELEASE'
    defines+=(--define "sshscope_release $SSHSCOPE_RPM_RELEASE")
fi

[[ -f $binary ]] || fail "release binary missing: $binary"
header=$(readelf -hW -- "$binary") || fail 'cannot read release ELF header'
[[ $header == *'ELF64'* && $header =~ Machine:[[:blank:]]+$machine[[:space:]] ]] ||
    fail "binary architecture does not match $arch"
segments=$(readelf -lW -- "$binary") || fail 'cannot read ELF program headers'
if [[ $segments =~ (^|$'\n')[[:blank:]]+(INTERP|DYNAMIC)[[:blank:]] ]]; then
    fail 'expected the static Go binary produced by scripts/build-release.sh'
fi

mkdir -p -- "$3"
topdir=$(cd -- "$3" && pwd)
mkdir -p -- "$topdir/SOURCES"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}
[[ $epoch =~ ^[0-9]+$ ]] || fail 'SOURCE_DATE_EPOCH must be a Unix timestamp'
export SOURCE_DATE_EPOCH=$epoch

# Stage only files explicitly intended for distribution. The archive contains
# the original resource templates shared with the local installer.
tree=sshscope-$version
mkdir -- "$stage/$tree"
install -m 0755 -- "$binary" "$stage/$tree/sshscope"
install -m 0644 -- "$repo"/{README.md,README.ru.md,CHANGELOG.md,BENCHMARKS.md,API.md,ARCHITECTURE.md,LICENSE,THIRD_PARTY_NOTICES} \
    "$repo"/packaging/{systemd/sshscope.service,desktop/sshscope.desktop,icons/sshscope.svg} \
    "$stage/$tree"
install -m 0644 -- "$repo/packaging/rpm/README.md" "$stage/$tree/RPM.md"
tar -C "$stage" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -cf - "$tree" | gzip -n > "$stage/source.tar.gz"
install -m 0644 -- "$stage/source.tar.gz" "$topdir/SOURCES/$tree-$arch.tar.gz"

rpmbuild -bb --target "$arch" --define "_topdir $topdir" \
    --define '_buildhost localhost' --define 'use_source_date_epoch_as_buildtime 1' \
    --define 'build_mtime_policy clamp_to_source_date_epoch' \
    "${defines[@]}" "$repo/packaging/rpm/sshscope.spec"
