# SSHScope

<img src="packaging/icons/sshscope.svg" width="60" height="60" alt="SSHScope logo">

SSHScope is a local, read-only browser interface for inventorying OpenSSH keys and client configurations on Linux. It gives you one place to inspect declared hosts, see which key files they reference, and catch scan problems across registered sources.

[Releases](https://github.com/Dev0Axx/SSHScope/releases) · [Русский](README.ru.md)

**v0.1.3 measurements:** 10.39 MB binary / 3.57 MB RPM (x86_64) · 9.8 MiB idle RSS · 3.20 ms median HTTP readiness · recursive resource discovery · no required cloud service or external database.

## Project Vision

SSHScope aims to be a lightweight, local OpenSSH-native tool for the daily work of developers, system administrators, and DevOps engineers. Its principles are OpenSSH compatibility, a small runtime, local-first operation, security by design, automation, and preserving existing SSH files and workflows after removal. It runs without Electron, telemetry, accounts, mandatory cloud services, or external databases.

## Platform Support

SSHScope currently provides official packages for Fedora Linux. Fedora is the first officially supported platform. Support for other Linux distributions, including Debian and Ubuntu, is planned. Windows support may be explored in the future. Linux remains the primary development focus.

## Roadmap for v1.0

| Area | Planned capabilities |
| --- | --- |
| Keys | Discovery, generation, import and export, fingerprints, algorithms, permission checks, duplicates, ssh-agent integration. |
| Hosts | Creation, editing and grouping, IdentityFile, ProxyJump, users and ports, quick connect and reachability. |
| Tunnels | Local, remote and dynamic forwarding, start and stop, reconnection, autostart and monitoring. |
| Configuration | Safe edits to Host, Match and Include, preview, validation, backups and rollback. |
| Security | Key and configuration checks, connection diagnostics and known_hosts management. |
| Automation | CLI for core operations, machine-readable output and scripting. |
| Distribution | RPM and DEB for amd64 and arm64, automated builds and releases. |

This is a preliminary roadmap. The features of the current release are listed separately below.

## Features

- **Overview** shows the last scan, key and host counts, and diagnostics.
- **Keys** groups matching public and private key files by fingerprint. It shows key metadata, certificates, and declared host bindings.
- **Hosts** shows literal aliases and declared parameters, including `Include`, `IdentityFile`, `ProxyJump`, and forwarding directives.
- **Sources** lets you register files and directories or change which ones are scanned.
- **Recursive discovery** traverses registered directory sources into nested subdirectories, within a bounded depth of 16 levels, per-source limits of 64 listed directories and 1024 inspected entries, and a shared scan-wide walk budget of 256 directories and 4096 entries. Symbolic links are never followed, mount points are never crossed, and every reached limit is reported as a localized English or Russian diagnostic.
- **Settings** provides English and Russian translations, five color themes (Light, Graphite, Dark, Nord, Sand) with palette previews, and session controls. Theme and language are selected only on the Settings page.
- **Desktop and CLI** open an authenticated browser tab through the user systemd service.

## Screenshots

These screenshots use generated test keys and a synthetic OpenSSH configuration.

![Overview with synthetic keys and hosts](docs/screenshots/overview.png)

![Key inventory with synthetic keys](docs/screenshots/keys.png)

![Hosts page with a synthetic OpenSSH declaration](docs/screenshots/hosts.png)

![Settings with five theme previews](docs/screenshots/settings.png)

## Requirements

- Fedora Linux on x86_64 or aarch64 for the release RPMs, with Linux kernel 5.6 or later and support for `openat2`.
- A regular user session with systemd and a working `XDG_RUNTIME_DIR`.
- A default browser that can open a private local HTML file through `xdg-open`. Sandboxed browsers may need access through the desktop file handler.

## Install and open

Download the RPM for your architecture from [GitHub Releases](https://github.com/Dev0Axx/SSHScope/releases). Compare its SHA-256 digest with the release notes and install the downloaded file with administrator privileges:

```sh
sha256sum ./sshscope-0.1.3-1.fc45.x86_64.rpm
dnf install ./sshscope-0.1.3-1.fc45.x86_64.rpm
```

On ARM64, use the file ending in `.aarch64.rpm`. For migration from SSH Manager, stop its old user service with `systemctl --user disable --now ssh-manager.service` to release port 8484. Use the old checkout’s installer for optional removal. To migrate settings, copy `ssh-manager/settings.json` to `sshscope/settings.json` in your XDG config directory before launching SSHScope, if the destination does not exist. SSHScope leaves the old files intact.

As your regular user, launch **SSHScope** from the application menu or run:

```sh
sshscope open
```

The CLI starts the user service if needed, waits for its private control socket, and opens a browser session. Running `sshscope` with no arguments does the same.

### Manage the user service

```sh
systemctl --user enable --now sshscope.service   # Optional login autostart
sshscope status
sshscope restart
systemctl --user stop sshscope.service
systemctl --user disable --now sshscope.service
journalctl --user -u sshscope.service
```

To update, run `dnf upgrade ./<new-package>.rpm` with administrator privileges. If the old process is still running after the upgrade, run `systemctl --user daemon-reload` and `systemctl --user try-restart sshscope.service`. Open a new tab with `sshscope open` after restarting.

To remove the package, disable and stop the service as above and run `dnf remove sshscope` with administrator privileges. Settings and SSH files remain available. If you started the service directly with `sshscope serve`, stop it using Ctrl+C in that terminal.

## Build from source

The build uses Go 1.27.4 or a compatible newer version, Node.js 22.12+ on the 22 branch or Node.js 24+, and npm.

```sh
arch=$(uname -m)
./scripts/build-release.sh 0.1.3 "$arch" "dist/release/$arch"
"dist/release/$arch/sshscope" --version
"dist/release/$arch/sshscope" serve
```

In another terminal in the same user session, run `"dist/release/$arch/sshscope" open`. For a per-user checkout installation, use `./scripts/local-install.sh install`. See the [RPM build and lifecycle guide](packaging/rpm/README.md) for packaging prerequisites, cross-builds, and verification.

## Architecture and security

A single Go process serves the embedded React interface over loopback HTTP and listens on a private Unix socket. The CLI uses that socket to obtain a short-lived, single-use browser launch. Browser sessions expire on restart. SSHScope checks the origin and scope of requests and keeps private key contents out of browser responses.

Scans read registered files through Linux `openat2`, reject symlinks in those paths, walk directory sources recursively within bounded depth, per-source directory and entry limits, and a shared scan-wide walk budget, and apply resource limits. SSHScope never executes SSH configuration commands. Application settings are stored separately using XDG directories. See the [architecture](ARCHITECTURE.md), [API contract](API.md), and [backend report](BACKEND_REPORT.md) for details.

## Known limitations

- Configuration inspection is static. It shows declarations and file associations. It does not calculate the effective OpenSSH configuration or verify network reachability.
- SSH key generation, SSH connections, SSH agent management, and active tunnels are outside this release.
- Only one service can bind loopback port 8484 per network namespace, even when users have separate sessions.
- Local HTTP assumes a trusted desktop and user account. It is intended for same-machine access.
- Settings saved with the Nord or Sand theme are rejected by v0.1.2, which accepts only `light`, `medium`, and `dark`. Downgrading to v0.1.2 requires resetting `ui.theme` in the settings file by hand; SSHScope never modifies the file automatically.

## License

SSHScope is released under the [MIT License](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES) for the bundled software and [CHANGELOG.md](CHANGELOG.md) for release history.

## Performance

Daemon timings were taken on Fedora 45 x86_64 and exclude the browser. ARM64 measurements cover artifact sizes only. See [BENCHMARKS.md](BENCHMARKS.md) for the environment and reproduction details.

v0.1.3 figures: JS and CSS: 414,459 B raw and 123,528 B gzip. Idle: 11 FDs, 0 CPU ticks over 30 s, MemoryCurrent 3,026,944 B and MemoryPeak 3,293,184 B in separate scope runs. Median HTTP readiness 3.195 ms over 10 fresh starts. Discovery of 5 / 25 / 50 pairs: 0.205 / 0.948 / 1.935 ms. Recursive traversal of 100 flat key pairs: 3.472 ms; depth- and directory-heavy shapes stay sub-millisecond under the bounded budgets.

### Performance targets for v1.0

These are engineering targets. Actual results depend on the hardware and workload.

| Metric | v0.1.0 | v0.1.2 | v0.1.3 | v1.0 target |
| --- | ---: | ---: | ---: | ---: |
| Binary / RPM x86_64 | 10.38 / 3.56 MB | 10.39 / 3.57 MB | 10.39 / 3.57 MB | ≤ 15 / 5 MB |
| Binary / RPM aarch64 | 9.70 / 3.18 MB | 9.70 / 3.19 MB | 9.70 / 3.19 MB | ≤ 15 / 5 MB |
| Idle RSS | 10.1 MiB | 9.9 MiB | 9.8 MiB | ≤ 30 MiB |
| Idle CPU | 0% (30 s) | 0% (30 s) | 0% (30 s) | ≤ 0.1% |
| HTTP readiness | 2.89 ms | 3.03 ms | 3.20 ms | ≤ 100 ms |
| Scan 50 key pairs | 1.924 ms | 2.009 ms | 1.935 ms | ≤ 20 ms |
| External databases | 0 | 0 | 0 | 0 |
| Required outbound requests | 0 | 0 | 0 | 0 |
