# SSHScope benchmarks

Measurements across releases. Sections are labelled with the release they
describe; the current release figures are in "v0.1.3 release measurements"
below. Unless a section says otherwise, figures describe the v0.1.0 baseline.

## Environment

Fedora Linux 45, kernel 7.3.4-300.fc45.x86_64, Intel Core i7-12700H,
20 logical CPUs and approximately 15 GiB of RAM. Go 1.27.4, Node.js
22.23.1, Vite 8.4.0. Release binaries use CGO_ENABLED=0 and an embedded
frontend. The host was not reserved for benchmarks and frequencies were not
pinned. ARM64 sizes are from cross-built artifacts. All runtime data below
are from native x86_64, with no browser process counted.

## Artifacts

| Metric | x86_64 | aarch64 |
| --- | ---: | ---: |
| Release binary | 10,375,328 B | 9,699,488 B |
| Fedora 45 RPM, rounded | 3.56 MB | 3.18 MB |

The JS and CSS assets total 411,794 B uncompressed and 122,849 B when
compressed separately with `gzip -n -9`. The HTML entry is excluded.

Reproduce with `scripts/build-release.sh` and `packaging/rpm/build.sh` for
each architecture, then use `stat -c %s` on the executable and RPM.
Count each JS and CSS file under `frontend/dist/assets` before and after
piping it through `gzip -n -9c`.

## Startup, idle and repeated scanning

| Check | Result |
| --- | ---: |
| HTTP readiness, median of 10 fresh starts | 2.89 ms |
| Process RSS one second after readiness | 10,356 KiB |
| Open FDs at idle | 10 |
| Process CPU at idle, 30 s | 0 ticks observed |
| systemd MemoryCurrent at idle | 3,760,128 B |
| systemd MemoryPeak, startup through idle sample | 4,321,280 B |

Use a temporary home, XDG configuration and private XDG runtime directory.
Register one directory containing synthetic Ed25519 key pairs and a
configuration with aliases and hostnames under `.example.test`. Run each
instance as a regular user on an isolated loopback. Start the timer before
launching `sshscope serve`. Poll the control socket approximately every 1 ms
until it returns the origin, then fetch `GET /api/v1/health` on loopback with
its canonical Host. Stop the timer after reading a successful response.
Terminate the daemon between samples. This includes process and HTTP startup,
with no systemd activation time.

The idle and repeat run used rootless Fedora with systemd. Read VmRSS from
`/proc/PID/status`, count entries under `/proc/PID/fd`, and calculate CPU
as the change in utime plus stime from `/proc/PID/stat` divided by
`getconf CLK_TCK` and the elapsed seconds. The resolution is one scheduler
tick. The observed zero is a measurement at that precision. For cgroup
values use a separate transient user unit on the host and query
`systemctl --user show UNIT -p MemoryCurrent -p MemoryPeak` one second
after readiness. The container did not expose those counters. Cgroup memory
and process RSS measure different things and were sampled in separate runs.

For the repeat test, acquire a session using a synthetic launch, then make
1,000 sequential authenticated `POST /api/v1/scan` calls against 50 pairs and
100 alias declarations. Read each response before the next request.

| Sample | Process RSS (KiB) | FDs |
| --- | ---: | ---: |
| Idle before scans | 10,356 | 10 |
| 100 scans | 16,432 | 10 |
| 500 scans | 16,900 | 10 |
| 1,000 scans | 16,808 | 11 |
| Two seconds later | 16,808 | 10 |

RSS settled above the initial idle baseline in this run. The FD count
returned to baseline after the last HTTP connection closed. This is a
bounded observation from one run.

## Discovery benchmarks

Run the repository benchmarks on Linux:

```sh
go test -run '^$' -bench BenchmarkDiscovery -benchmem -count=3 -benchtime=500ms ./internal/discovery
```

Report the median of the three calibrated results for each scenario. These
measure Discovery in-process. Test data are generated before the timer.
HTTP, JSON encoding and browser rendering are outside these timings.

| Scenario | Median |
| --- | ---: |
| 5 key pairs, 10 host aliases | 0.193 ms |
| 25 key pairs, 50 host aliases | 0.931 ms |
| 50 key pairs, 100 host aliases, nested Include | 1.924 ms |
| Stress: scan-wide configuration line budget | 19.958 ms |

The 50-pair case ran 301–334 iterations per sample. The stress case ran
26–31 iterations per sample. Stress deliberately exceeds the scan-wide
configuration budget and measures bounded processing of a partial result.

## Recursive discovery stabilisation (v0.1.2)

Measurements for the recursive directory-traversal feature. Same host and
toolchain as above: Go 1.27.4, Node.js 22.23.1, Vite 8.4.0, Fedora Linux 45,
kernel 7.3.6, Intel Core i7-12700H. Every discovery figure is an in-process
`ScanWithOptions` call on synthetic Ed25519 fixtures generated before the
timer; HTTP, JSON encoding and browser rendering are outside these timings.
The v0.1.1 baseline ran from a detached `git worktree` at the `v0.1.1` tag, so
the working tree was never stashed or reset. The host was not reserved and
frequencies were not pinned; treat sub-millisecond deltas as bounded
observations from one run.

### Common discovery path: v0.1.1 against current

`BenchmarkDiscovery` is byte-identical in both trees (flat key pairs plus an
Include-driven configuration graph), so it measures the shared scan pipeline.
Figures are medians of five `-benchtime=200ms` runs.

| Scenario | Metric | v0.1.1 | current | Δ |
| --- | --- | ---: | ---: | ---: |
| 5 pairs, 10 aliases | ns/op | 196,083 | 210,774 | +7.5% |
| | B/op | 90,575 | 92,846 | +2.5% |
| | allocs/op | 1,136 | 1,164 | +2.5% |
| 25 pairs, 50 aliases | ns/op | 902,409 | 944,658 | +4.7% |
| | B/op | 431,219 | 441,479 | +2.4% |
| | allocs/op | 5,386 | 5,496 | +2.0% |
| 50 pairs, 100 aliases, nested Include | ns/op | 1,950,629 | 2,009,237 | +3.0% |
| | B/op | 883,785 | 932,397 | +5.5% |
| | allocs/op | 10,783 | 11,059 | +2.6% |

The time deltas sit inside the run-to-run noise of these in-process
benchmarks — the five-run ranges overlap and the smallest fixture is the noisiest
— while the allocation and byte deltas are consistent at +2% to +5.5%. The
dominant new cost is the walk's per-entry type check: each directory entry is
opened with `openat2(O_PATH)` and `fstat`-ed to decide descent versus candidate,
three syscalls per entry. The v0.1.1 `Enumerate` listed a directory with a
single `Readdirnames` and issued no per-entry syscalls because it never
recursed. That per-entry check is the price of symlink-safe, mount-safe,
bounded recursion; it is deliberately not replaced by `d_type` hints, which
are unreliable on several filesystems and would weaken the boundary guarantee.
Peak RSS of the benchmark process (`/usr/bin/time -v`, `-benchtime=30x
-count=3`) was 135,160 KiB for v0.1.1 and 135,928 KiB for current (+0.6%), so
the regression does not move steady-state memory.

Reproduce:

```sh
# baseline from a detached worktree at the v0.1.1 tag
git worktree add --detach /tmp/sshscope-v011 v0.1.1
cd /tmp/sshscope-v011 && go test -run '^$' -bench 'BenchmarkDiscovery$' \
  -benchmem -benchtime=200ms -count=5 ./internal/discovery
# current working tree
cd /path/to/SSHScope && go test -run '^$' -bench 'BenchmarkDiscovery$' \
  -benchmem -benchtime=200ms -count=5 ./internal/discovery
```

### Recursive traversal cost (current)

`BenchmarkRecursiveDiscoveryWalk` measures full scans of the tree shapes that
recursion introduces. Figures are medians of five `-benchtime=100ms` runs. Each
fixture is validated once before the measured loop.

| Scenario | Median | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| 100 flat key pairs (201 files) | 3.412 ms | 1,327,839 | 16,546 |
| depth-5 chain, pair + config per level (16 files) | 0.251 ms | 72,712 | 983 |
| 240 flat pairs, truncated at the 256-candidate budget | 4.364 ms | 1,492,821 | 18,765 |
| 60 empty subdirectories, root pair + config | 0.270 ms | 35,803 | 688 |
| 15-deep chain, leaf pair + config | 0.104 ms | 21,917 | 356 |
| 200 symlinks (alternating dir/file) + config | 0.448 ms | 198,001 | 2,101 |
| 240 foreign non-SSH files + config | 1.580 ms | 403,624 | 5,135 |

Scan time tracks the number of discovered files (the read stage dominates),
while directory- and depth-heavy shapes with few files stay sub-millisecond:
traversal work is bounded by the directory and entry budgets rather than by
tree shape alone. The recursive benchmark process peaked at 133,672 KiB RSS.

Reproduce:

```sh
go test -run '^$' -bench 'BenchmarkRecursiveDiscoveryWalk' \
  -benchmem -benchtime=100ms -count=5 ./internal/discovery
```

### Memory and resource separation

Over 300 sequential scans of one mixed nested fixture on the current tree, the
four memory concepts separate cleanly. Live heap and object counts were sampled
after two `runtime.GC` passes; FDs were counted under `/proc/self/fd`.

| Concept | Value | Meaning |
| --- | ---: | --- |
| Total allocated (300 scans) | ~138 MB (~460 KB/scan) | Throughput; fully reclaimable |
| Live heap (HeapAlloc) | 531,880 → 491,664 B | Flat; −40 KB after GC, no per-scan retention |
| Peak RSS (process) | ~134 MB | Dominated by the Go runtime and test harness |
| Open FDs | 7 → 7 | No descriptor leak |
| Goroutines | 2 → 2 | No goroutine leak |

Total allocation is high but every scan result is reclaimable: live heap and
live object count return to baseline, and FDs and goroutines are flat across
the run. No cgroup memory limit applies — the service runs in a per-user
systemd scope without containerisation, and cgroup counters were not sampled
for these in-process runs. Cgroup memory and process RSS measure different
things, as noted above.

## v0.1.2 release measurements

Final artefact and daemon measurements for the v0.1.2 release. Same host,
toolchain and synthetic fixtures as the stabilisation section above:
synthetic Ed25519 key pairs, `.example.test` aliases and an Include-driven
configuration, generated before any measurement. Every runtime measurement
ran the daemon in a fresh user and network namespace (`unshare` with
`CLONE_NEWUSER|CLONE_NEWNET`, own uid/gid map, loopback brought up
in-process) so it could bind `127.0.0.1:8484` without touching the installed
user service, which was never stopped or modified.

### Artifacts

| Metric | x86_64 | aarch64 |
| --- | ---: | ---: |
| Release binary | 10,387,616 B | 9,699,488 B |
| Fedora 45 RPM, rounded | 3.57 MB | 3.19 MB |

Reproduce with `scripts/build-release.sh 0.1.2 <arch> <dir>` and
`packaging/rpm/build.sh` per architecture, then `stat -c %s`. The x86_64
build is byte-reproducible: a rebuild from the release tree produced an
identical SHA-256. The aarch64 binary is byte-size-identical to the v0.1.0
artifact because of arm64 linker alignment; its content is verified as
v0.1.2 by the embedded version string and the recursive-discovery diagnostic
strings. The JS and CSS assets total 413,051 B uncompressed and 123,055 B
when compressed separately with `gzip -n -9`.

### Daemon runtime

| Check | Result |
| --- | ---: |
| HTTP readiness, median of 10 fresh starts | 3.026 ms |
| Process RSS at idle, median of 5 samples | 10,148 KiB |
| Open FDs at idle | 11 |
| Process CPU at idle, 30 s | 0 ticks observed |
| systemd MemoryCurrent at idle | 3,260,416 B |
| systemd MemoryPeak, startup through idle sample | 3,309,568 B |

Readiness follows the v0.1.0 procedure: private XDG home, configuration and
runtime directory; start the timer before launching `sshscope serve`; poll
the control socket approximately every 1 ms until it returns the origin,
then fetch `GET /api/v1/health` on loopback with its canonical Host and stop
the timer after the successful response. The ten samples spanned
2.723–5.413 ms.

RSS is the median of five fresh namespace runs sampled one second after
readiness; the samples spanned 10,060–10,324 KiB. The scope runs below
reported daemon RSS around 9,520–9,544 KiB, roughly 5% lower; the release
figure reports the namespace median so readiness, RSS, FD and CPU come from
one consistent measurement path.

The idle FD count is 11: three standard descriptors, one eventpoll, one
eventfd, three sockets (HTTP listener, control listener, IPv6 loopback
reservation), the instance lock, the runtime directory descriptor, and one
cgroup `cpu.max` descriptor held in this measurement environment. The
v0.1.0 baseline reported 10 without that descriptor.

CPU is the change in utime plus stime over a 30-second idle window divided
by `getconf CLK_TCK`; the observed zero is a measurement at one scheduler
tick of resolution, as in the baseline.

Cgroup values were sampled in separate runs: the daemon was the sole process
of a transient user scope (`systemd-run --user --scope`) launched through a
small C launcher that sets up the namespace and `execve`s the daemon, so no
harness memory contaminates the counters. `memory.current` and
`memory.peak` were read from the scope one second after the daemon printed
its ready line; median of three runs (current 2,560,000–3,309,568 B, peak
3,260,416–3,383,296 B). Cgroup memory and process RSS measure different
things and were sampled in separate runs, as in the v0.1.0 baseline.

Against the v0.1.0 baseline: readiness 2.89 → 3.026 ms and scan-time
deltas are within run-to-run noise; idle RSS 10,356 → 10,148 KiB; idle CPU
0 → 0 ticks; MemoryCurrent 3,760,128 → 3,260,416 B and MemoryPeak
4,321,280 → 3,309,568 B, both lower. The recursive traversal adds no
measured idle cost, consistent with the bounded budgets: traversal happens
during scans, not at rest.

## v0.1.3 release measurements

Final artefact and daemon measurements for the v0.1.3 release. Same host,
toolchain and synthetic fixtures as the sections above: synthetic Ed25519
key pairs, `.example.test` aliases and an Include-driven configuration,
generated before any measurement. Every runtime measurement ran the daemon
in a fresh user and network namespace (`unshare` with
`CLONE_NEWUSER|CLONE_NEWNET`, own uid/gid map, loopback brought up
in-process) so it could bind `127.0.0.1:8484` without touching the installed
user service, which was never stopped or modified. The discovery pipeline
source is unchanged from v0.1.2; only the frontend, settings validation and
packaging differ, so the discovery figures below measure the same code on a
different release tree.

### Artifacts

| Metric | x86_64 | aarch64 |
| --- | ---: | ---: |
| Release binary | 10,391,712 B | 9,699,488 B |
| Fedora 45 RPM, rounded | 3.57 MB | 3.19 MB |

Reproduce with `scripts/build-release.sh 0.1.3 <arch> <dir>` and
`packaging/rpm/build.sh` per architecture, then `stat -c %s`. The x86_64
build is byte-reproducible: a rebuild from the release tree produced an
identical SHA-256. The aarch64 binary is byte-size-identical to the v0.1.0
and v0.1.2 artifacts because of arm64 linker alignment; its content is
verified as v0.1.3 by the embedded version string and the Nord and Sand
theme previews in the embedded frontend. The JS and CSS assets total
414,459 B uncompressed and 123,528 B when compressed separately with
`gzip -n -9`.

### Daemon runtime

| Check | Result |
| --- | ---: |
| HTTP readiness, median of 10 fresh starts | 3.195 ms |
| Process RSS at idle, median of 5 samples | 9,984 KiB |
| Open FDs at idle | 11 |
| Process CPU at idle, 30 s | 0 ticks observed |
| systemd MemoryCurrent at idle | 3,026,944 B |
| systemd MemoryPeak, startup through idle sample | 3,293,184 B |

Readiness follows the v0.1.2 procedure: private XDG home, configuration and
runtime directory; start the timer before launching `sshscope serve`; poll
the control socket approximately every 1 ms until it returns the origin,
then fetch `GET /api/v1/health` on loopback with its canonical Host and stop
the timer after the successful response. The ten samples spanned
2.840–5.733 ms.

RSS is the median of five fresh namespace runs sampled one second after
readiness; the samples spanned 9,792–10,256 KiB. The scope runs below
reported daemon RSS around 9,540–9,544 KiB, roughly 4% lower; the release
figure reports the namespace median so readiness, RSS, FD and CPU come from
one consistent measurement path.

The idle FD count is 11, the same composition as v0.1.2: three standard
descriptors, one eventpoll, one eventfd, three sockets (HTTP listener,
control listener, IPv6 loopback reservation), the instance lock, the runtime
directory descriptor, and one cgroup `cpu.max` descriptor held in this
measurement environment.

CPU is the change in utime plus stime over a 30-second idle window divided
by `getconf CLK_TCK`; the observed zero is a measurement at one scheduler
tick of resolution, as in the baseline.

Cgroup values were sampled in separate runs: the daemon was the sole process
of a transient user scope (`systemd-run --user --scope`) launched through a
small C launcher that sets up the namespace and `execve`s the daemon, so no
harness memory contaminates the counters. `memory.current` and
`memory.peak` were read from the scope one second after the daemon printed
its ready line; median of three runs (current 2,674,688–3,293,184 B, peak
3,051,520–3,620,864 B). Cgroup memory and process RSS measure different
things and were sampled in separate runs, as in the v0.1.2 baseline.

Against v0.1.2: readiness 3.026 → 3.195 ms and the scan-time deltas are
within run-to-run noise; idle RSS 10,148 → 9,984 KiB; idle CPU 0 → 0 ticks;
MemoryCurrent 3,260,416 → 3,026,944 B and MemoryPeak 3,309,568 → 3,293,184
B, both lower. The theme work touches only the frontend bundle and settings
validation, and adds no measured idle cost.

### Discovery benchmarks

The discovery package source is unchanged from v0.1.2, so these figures
measure the same pipeline on the v0.1.3 tree. Same command as the v0.1.2
comparison section:

```sh
go test -run '^$' -bench BenchmarkDiscovery -benchmem -count=5 -benchtime=200ms ./internal/discovery
```

| Scenario | v0.1.3 median | v0.1.2 figure | Δ |
| --- | ---: | ---: | ---: |
| 5 pairs, 10 aliases | 0.205 ms | 0.211 ms | −2.5% |
| 25 pairs, 50 aliases | 0.948 ms | 0.945 ms | +0.3% |
| 50 pairs, 100 aliases, nested Include | 1.935 ms | 2.009 ms | −3.7% |
| Stress: scan-wide configuration line budget | 18.783 ms | 19.958 ms | −5.9% |

Per-operation allocations are identical to v0.1.2 (1,164 / 5,496 / 11,059
allocs/op), and the time deltas sit inside the run-to-run noise of these
in-process benchmarks. The stress case ran 12 iterations per sample; its
v0.1.2 figure was recorded with `-benchtime=500ms -count=3`, so the stress
delta spans different calibration parameters and both runs measure the same
bounded partial-result processing.

### Recursive traversal cost

`BenchmarkRecursiveDiscoveryWalk`, medians of five `-benchtime=100ms`
runs, same fixtures and budgets as v0.1.2:

| Scenario | Median | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| 100 flat key pairs (201 files) | 3.472 ms | 1,327,967 | 16,546 |
| depth-5 chain, pair + config per level (16 files) | 0.233 ms | 72,704 | 983 |
| 240 flat pairs, truncated at the 256-candidate budget | 4.726 ms | 1,493,379 | 18,765 |
| 60 empty subdirectories, root pair + config | 0.270 ms | 35,833 | 688 |
| 15-deep chain, leaf pair + config | 0.103 ms | 21,912 | 356 |
| 200 symlinks (alternating dir/file) + config | 0.462 ms | 197,900 | 2,101 |
| 240 foreign non-SSH files + config | 1.521 ms | 403,640 | 5,134 |

The flat 100-pair figure moved 3.412 → 3.472 ms (+1.8%) against v0.1.2,
inside the run-to-run noise of these shapes; every other scenario is within
a few percent of its v0.1.2 value. Directory- and depth-heavy shapes with
few files stay sub-millisecond, as in v0.1.2.

Reproduce:

```sh
go test -run '^$' -bench 'BenchmarkRecursiveDiscoveryWalk' \
  -benchmem -benchtime=100ms -count=5 ./internal/discovery
```
