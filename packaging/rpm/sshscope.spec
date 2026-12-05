# Source0 already contains the stripped, independently built Go binary.
%global debug_package %{nil}
%global _build_id_links none
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}

Name:           sshscope
Version:        0.1.3
Release:        %{!?sshscope_release:1}%{?sshscope_release}%{?dist}
Summary:        Local web interface for inspecting OpenSSH resources
License:        MIT AND Apache-2.0 AND BSD-3-Clause AND ISC
URL:            https://github.com/Dev0Axx/SSHScope
Source0:        %{name}-%{version}-%{_target_cpu}.tar.gz
ExclusiveArch:  x86_64 aarch64
BuildRequires:  desktop-file-utils
BuildRequires:  systemd-rpm-macros
Requires:       hicolor-icon-theme
Requires:       systemd
Requires:       xdg-utils

%description
SSHScope is a local, read-only inventory of OpenSSH keys and client
configuration. It runs as a per-user service and opens its embedded web
interface in the default browser.

%prep
%setup -q

%build
:

%install
install -Dpm 0755 sshscope %{buildroot}%{_bindir}/sshscope
install -Dpm 0644 sshscope.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/sshscope.svg
install -d %{buildroot}%{_userunitdir} %{buildroot}%{_datadir}/applications
sed 's|^ExecStart=.*|ExecStart=%{_bindir}/sshscope serve|' sshscope.service \
    > %{buildroot}%{_userunitdir}/sshscope.service
sed 's|^Exec=.*|Exec=%{_bindir}/sshscope open|' sshscope.desktop \
    > %{buildroot}%{_datadir}/applications/sshscope.desktop

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/sshscope.desktop

%post
%systemd_user_post sshscope.service

%preun
%systemd_user_preun sshscope.service

%postun
%systemd_user_postun_with_restart sshscope.service

%files
%{_bindir}/sshscope
%{_userunitdir}/sshscope.service
%{_datadir}/applications/sshscope.desktop
%{_datadir}/icons/hicolor/scalable/apps/sshscope.svg
%doc README.md README.ru.md CHANGELOG.md BENCHMARKS.md API.md ARCHITECTURE.md RPM.md
%license LICENSE THIRD_PARTY_NOTICES

%changelog
* Sat Dec 05 2026 SSHScope contributors - %{version}-%{release}
- Centralize appearance and language preferences in Settings with five themes.

* Sat Dec 05 2026 SSHScope contributors - %{version}-%{release}
- Add recursive discovery of nested SSH resources with bounded traversal budgets.

* Sun Nov 29 2026 SSHScope contributors - %{version}-%{release}
- Add standalone Fedora packaging for the read-only MVP.
