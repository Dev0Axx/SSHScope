# SSHScope v0.1.0 benchmarks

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
