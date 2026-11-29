#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s install [--enable] | uninstall\n' "${0##*/}"
}

fail() {
    printf 'SSHScope: %s\n' "$*" >&2
    exit 1
}

case "${1-}:${2-}:$#" in
    install::1|install:--enable:2|uninstall::1) action=$1 ;;
    --help::1|-h::1) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

[[ $EUID != 0 ]] || fail "run this script as a regular user"
[[ ${HOME-} == /* && $HOME != / ]] || fail "HOME must be an absolute home directory"
config=${XDG_CONFIG_HOME-}
data=${XDG_DATA_HOME-}
[[ $config == /* ]] || config=$HOME/.config
[[ $data == /* ]] || data=$HOME/.local/share
for path in "$HOME" "$config" "$data"; do
    [[ ! $path =~ [[:cntrl:]] ]] || fail "installation paths must not contain control characters"
done
bin=$HOME/.local/bin/sshscope
[[ $bin != *=* ]] || fail "desktop entries cannot use executable paths containing '='"
unit=sshscope.service
unit_dir=${config%/}/systemd/user
manifest=${data%/}/sshscope/local-install.manifest
targets=("$bin" "$unit_dir/$unit" "${data%/}/applications/sshscope.desktop"
    "${data%/}/icons/hicolor/scalable/apps/sshscope.svg")

digest() {
    local checksum
    checksum=$(sha256sum < "$1") || return
    printf '%s' "${checksum%% *}"
}

# The manifest grants ownership only to the fixed destinations and exact bytes
# installed by this script. Never interpret its contents as shell input.
previous=()
if [[ -e $manifest || -L $manifest ]]; then
    [[ -f $manifest && ! -L $manifest && -O $manifest ]] || fail "invalid installation manifest: $manifest"
    mapfile -t record < "$manifest"
    [[ ${#record[@]} == 9 && ${record[0]} == sshscope-local-v1 ]] ||
        fail "invalid installation manifest: $manifest"
    for i in "${!targets[@]}"; do
        [[ ${record[1+2*i]} == "${targets[i]}" && ${record[2+2*i]} =~ ^[a-f0-9]{64}$ ]] ||
            fail "installation manifest does not match these XDG paths: $manifest"
        previous[i]=${record[2+2*i]}
    done
fi
for i in "${!targets[@]}"; do
    target=${targets[i]}
    if [[ -e $target || -L $target ]]; then
        [[ -n ${previous[i]-} && -f $target && ! -L $target && -O $target &&
            $(digest "$target") == "${previous[i]}" ]] ||
            fail "file already exists and is not owned by this installation: $target"
    fi
done

if [[ $action == uninstall && ${#previous[@]} == 0 ]]; then
    printf 'SSHScope has no local installation to remove.\n'
    exit 0
fi

paths=$(systemctl --user show -p UnitPath --value) ||
    fail "cannot reach the user systemd manager; run from the user's login session"
fragment=$(systemctl --user show "$unit" -p FragmentPath --value) ||
    fail "cannot inspect the user service"
if [[ -n $fragment && $(realpath -m -- "$fragment") != "$(realpath -m -- "${targets[1]}")" ]]; then
    fail "another user unit named $unit is loaded from $fragment"
fi

if [[ $action == uninstall ]]; then
    if [[ -n $fragment || -f ${targets[1]} ]]; then
        systemctl --user stop "$unit"
        systemctl --user disable "$unit"
    fi
    rm -f -- "${targets[@]}"
    systemctl --user daemon-reload
    rm -- "$manifest"
    printf 'SSHScope removed. Settings and SSH files were preserved.\n'
    exit 0
fi

# The current shell and the manager can have different XDG environments.
[[ " $paths " == *" $unit_dir "* ]] ||
    fail "the user systemd manager does not search $unit_dir; align XDG_CONFIG_HOME with the login session"

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build=$(mktemp -d)
staged=()
cleanup() {
    if (( ${#staged[@]} )); then
        rm -f -- "${staged[@]}"
    fi
    rm -rf -- "$build"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

version=${SSHSCOPE_VERSION:-0.1.1-dev}
[[ $version =~ ^[[:alnum:].+_-]+$ ]] || fail "invalid SSHSCOPE_VERSION"
(
    cd -- "$repo"
    npm --prefix frontend ci
    npm --prefix frontend run build
    go build -trimpath -ldflags="-s -w -X sshscope/internal/buildinfo.version=$version" \
        -o "$build/sshscope" ./cmd/sshscope
)
cp -- "$repo/packaging/systemd/$unit" "$build/$unit"
cp -- "$repo/packaging/icons/sshscope.svg" "$build/sshscope.svg"

# Escape Exec's quoting layer first, then the desktop entry string layer.
exec_path=${bin//%/%%}
exec_path=${exec_path//\\/\\\\}
exec_path=${exec_path//\"/\\\"}
exec_path=${exec_path//\$/\\\$}
exec_path=${exec_path//\`/\\\`}
exec_path=${exec_path//\\/\\\\}
while IFS= read -r line; do
    if [[ $line == Exec=* ]]; then
        # Keep field codes out of the executable GIO looks up before expansion.
        printf 'Exec=/usr/bin/env -- "%s" open\n' "$exec_path"
    else
        printf '%s\n' "$line"
    fi
done < "$repo/packaging/desktop/sshscope.desktop" > "$build/sshscope.desktop"

names=(sshscope "$unit" sshscope.desktop sshscope.svg)
modes=(0755 0644 0644 0644)
changed=false
for i in "${!targets[@]}"; do
    target=${targets[i]}
    checksum=$(digest "$build/${names[i]}")
    printf '%s\n%s\n' "$target" "$checksum" >> "$build/manifest-body"
    if [[ ! -f $target || $checksum != "${previous[i]-}" ||
        $(stat -c %a -- "$target") != "${modes[i]#0}" ]]; then
        mkdir -p -- "${target%/*}"
        staged[i]=$(mktemp -- "${target%/*}/.sshscope-install.XXXXXXXX")
        install -m "${modes[i]}" -- "$build/${names[i]}" "${staged[i]}"
        if (( i <= 1 )); then changed=true; fi
    fi
done
mkdir -p -- "${manifest%/*}"
manifest_tmp=$(mktemp -- "${manifest%/*}/.sshscope-install.XXXXXXXX")
staged[4]=$manifest_tmp
{
    printf 'sshscope-local-v1\n'
    cat -- "$build/manifest-body"
} > "$manifest_tmp"

running=false
if systemctl --user is-active --quiet "$unit"; then running=true; fi
for i in "${!targets[@]}"; do
    if [[ -v 'staged[i]' ]]; then
        mv -fT -- "${staged[i]}" "${targets[i]}"
    fi
done
mv -fT -- "$manifest_tmp" "$manifest"
systemctl --user daemon-reload
fragment=$(systemctl --user show "$unit" -p FragmentPath --value)
[[ -n $fragment && $(realpath -m -- "$fragment") == "$(realpath -m -- "${targets[1]}")" ]] ||
    fail "user systemd did not load the installed unit: ${targets[1]}"

if [[ ${2-} == --enable ]]; then
    systemctl --user enable "$unit"
fi
if $running && $changed; then
    "$bin" restart
elif [[ ${2-} == --enable ]]; then
    timeout 15s systemctl --user start "$unit"
    timeout 15s bash -c 'until "$1" status >/dev/null 2>&1; do sleep 0.1; done' bash "$bin" ||
        fail "service did not become ready; see journalctl --user -u $unit"
fi

printf 'SSHScope installed. Open it from the application menu or run %q open.\n' "$bin"
if [[ $(command -v sshscope || :) != "$bin" ]]; then
    printf 'To use sshscope by name, add "$HOME/.local/bin" to PATH in your shell configuration.\n'
fi
