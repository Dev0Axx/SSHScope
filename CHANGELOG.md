# Changelog

## 0.1.3

- Appearance and language controls moved from the header to the Settings
  page. The header now carries only the brand link and the session sign-out
  button.
- Nord and Sand join Light, Graphite, and Dark as the five selectable
  themes. The Settings appearance panel presents every theme as a card with
  a miniature schematic preview built from the theme's palette tokens; the
  active theme is marked with an accent border and a check. The theme grid
  adapts to narrow viewports.
- The Sand palette was refined for contrast, including a dedicated backdrop
  token. The Light, Graphite, and Dark palettes are unchanged.
- The internal theme ID `medium` still identifies Graphite and remains the
  default, so settings written by earlier versions load without migration
  and OpenSSH behavior is unaffected.
- Known limitation: settings saved with the Nord or Sand theme are rejected
  by v0.1.2, which accepts only `light`, `medium`, and `dark`. Downgrading
  to v0.1.2 requires resetting `ui.theme` in the settings file by hand;
  the file is never modified automatically.
- Release measurements are recorded in BENCHMARKS.md. The discovery pipeline
  is unchanged from v0.1.2; only the frontend, settings validation, and
  packaging differ.

## 0.1.2

- Recursive discovery: registered directory sources are traversed recursively
  instead of only one level deep, within a bounded depth of 16 levels,
  per-source limits of 64 listed directories and 1024 inspected entries, and a
  shared scan-wide walk budget of 256 directories and 4096 entries. Symbolic
  links are never followed and mount points are never crossed.
- Scan diagnostics report each traversal limit with a stable code
  (`depth_limit`, `directory_budget`, `entry_budget`, `scan_directory_budget`,
  `scan_entry_budget`) and a localized English and Russian message, so the
  reason an incomplete scan stopped is visible in the interface.
- Recursive traversal bounds listing and type-check work per source and per
  scan without raising the existing content-read budgets. Cached and
  overlapping sources share one walk and do not re-charge the scan budget.
- Integration tests serve the full HTTP stack on an isolated loopback
  endpoint, so they no longer race with or depend on a running SSHScope
  service.
- Extended security regression tests cover walk boundaries, symlink and
  cross-device rejection, traversal-limit diagnostics, and REST projection of
  the new diagnostic codes.
- Load testing and updated performance benchmarks for recursive discovery are
  documented in BENCHMARKS.md.

## 0.1.1

- Fixed inconsistent appearance of theme and language selectors.
- Clarified current and future platform support.
- Updated documentation screenshots.

## 0.1.0

First release of SSHScope for Linux.

- Read-only inventory of OpenSSH keys, certificates, and client configurations from registered files and directories.
- Fingerprint grouping, declared host aliases, Include relationships, IdentityFile associations, and visibility into declared jump hosts and forwarding rules.
- Embedded browser interface with English and Russian translations, three themes, and scan diagnostics.
- Authenticated browser launch from the CLI and Linux desktop, backed by a per-user systemd service.
- Fedora RPM packages for x86_64 and aarch64.

Active SSH connections, key management, and active tunnels are outside this release.
