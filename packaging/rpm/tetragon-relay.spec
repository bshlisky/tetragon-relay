# tetragon-relay.spec (step 8a Part C). Built in a Rocky Linux 9 container
# by scripts/build-rpm.sh, never on a developer machine.
#
#   rpmbuild -ba tetragon-relay.spec                   production: tetragon-relay, tetragon-relay-selinux
#   rpmbuild -ba --with lab tetragon-relay.spec        lab: tetragon-relay-lab (relayd built -tags testca)
#
# Defines the build script passes: commit (short git sha) and
# source_date_epoch (the commit time), so a rebuild of the same commit
# gives the same payload (C1).

%bcond_with lab

%global goipath github.com/bshlisky/tetragon-relay
%{!?commit: %global commit unknown}

# Go binaries are static and not stripped: relayd reports the sha256 of
# its own binary (Hello.agent_build_digest), which the controller
# allow-lists, so the shipped bytes must be exactly what `go build` made.
%global debug_package %{nil}
%global _build_id_links none
%global __brp_strip %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_mangle_shebangs %{nil}
# Reproducible payload: file mtimes and the build time from
# SOURCE_DATE_EPOCH (the commit time), no changelog-derived time.
%global source_date_epoch_from_changelog 0
%global clamp_mtime_to_source_date_epoch 1
%global use_source_date_epoch_as_buildtime 1
%global _buildhost tetragon-relay-build

%if %{with lab}
Name:           tetragon-relay-lab
Summary:        Tetragon relay agent, LAB BUILD (test enrollment; never for production)
%else
Name:           tetragon-relay
Summary:        Tetragon relay agent (signed policy and telemetry relay for Tetragon)
%endif
Version:        0.8.0
Release:        0.git%{commit}%{?dist}
License:        Proprietary
URL:            https://%{goipath}
Source0:        tetragon-relay-%{version}.tar.gz
Source1:        tetragon-relay.sysusers
ExclusiveArch:  x86_64

# The pinned Go toolchain (go1.27.4) is installed by scripts/build-rpm.sh,
# sha256-verified; it is not a distribution package.
BuildRequires:  systemd-rpm-macros
BuildRequires:  pkgconfig(systemd)
%if %{without lab}
BuildRequires:  selinux-policy-devel
BuildRequires:  bzip2
%endif

Requires(pre):  shadow-utils
%{?systemd_requires}
# The tetragon-relay-selinux module whenever the host runs the targeted
# policy (architecture 8.8).
Requires:       (tetragon-relay-selinux = %{version}-%{release} if selinux-policy-targeted)
# Tetragon v1.8.0 comes from its release tarball, not an RPM, so there is
# no Requires: on it. %%pre and %%post check that tetragon.service exists
# (the relay unit's BindsTo= names it), and relay-probe reports a missing
# unit as a host fact at every start, which refuses enforcement (C4).

%if %{with lab}
Conflicts:      tetragon-relay
Provides:       tetragon-relay-flavor = lab
%else
Conflicts:      tetragon-relay-lab
Provides:       tetragon-relay-flavor = production
%endif

%description
%if %{with lab}
LAB BUILD. NOT FOR PRODUCTION. relayd here is built with the testca tag:
it can enroll through a test CA, because the customer has not chosen SPIRE
or IdM yet. It audits build_flavor=lab at every start and reports it in
Hello; production controllers reject it (server contract, section 1.3).
%endif
relayd verifies signed Tetragon policy bundles from the management
controller, applies them with a fail-closed health window and rollback,
and relays signed, chained telemetry. This package also ships the Tetragon
configuration the relay depends on, as drop-ins only: options in
/usr/lib/tetragon-relay/tetragon.conf.d, a tetragon.service drop-in, a
baseline self-protection TracingPolicy and auditd rules.

%if %{without lab}
%package selinux
Summary:        SELinux policy module for the Tetragon relay agent
BuildArch:      noarch
Requires:       selinux-policy-targeted
Requires(post): selinux-policy-targeted
Requires(post): policycoreutils
Requires(post): policycoreutils-python-utils
Requires(postun): policycoreutils
Requires(postun): policycoreutils-python-utils
%{?selinux_requires}

%description selinux
The relay_t domain for relayd (architecture 8.8), the file and port types
it uses, and the tetragon_t/tetragon_var_run_t types for Tetragon's
daemon and socket. Installs with semodule and labels tcp/8443 (relay
controller), tcp/4317 (relay OTLP collector) and tcp/8081 (relay SPIRE
server). Sites that use other ports run `semanage port` (install.md).
%endif

%prep
%setup -q -n tetragon-relay-%{version}

%build
export GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=0
export GOCACHE=%{_builddir}/gocache GOPATH=%{_builddir}/gopath
version=%{version}-%{release}
ldflags="-X main.version=${version} -buildid="
%if %{with lab}
tags="-tags testca"
%else
tags=""
%endif
mkdir -p out
go build -trimpath -buildvcs=false ${tags} -ldflags "${ldflags}" -o out/relayd ./cmd/relayd
go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o out/relay-probe ./cmd/relay-probe
go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o out/tetragon-relay-generator ./cmd/tetragon-relay-generator
%if %{without lab}
make -C packaging/selinux -f %{_datadir}/selinux/devel/Makefile tetragon_relay.pp
bzip2 -9 -k packaging/selinux/tetragon_relay.pp
%endif

%install
install -D -m 0755 out/relayd %{buildroot}%{_libexecdir}/tetragon-relay/relayd
install -D -m 0755 out/relay-probe %{buildroot}%{_libexecdir}/tetragon-relay/relay-probe
install -D -m 0755 packaging/tetragon/tetragon-socket-perms %{buildroot}%{_libexecdir}/tetragon-relay/tetragon-socket-perms
install -D -m 0755 out/tetragon-relay-generator %{buildroot}%{_systemdgeneratordir}/tetragon-relay-generator
install -D -m 0644 packaging/systemd/tetragon-relay.service %{buildroot}%{_unitdir}/tetragon-relay.service
install -D -m 0644 packaging/rpm/tetragon-relay.sysusers %{buildroot}%{_sysusersdir}/tetragon-relay.conf
install -D -m 0644 packaging/rpm/tetragon-relay.tmpfiles %{buildroot}%{_tmpfilesdir}/tetragon-relay.conf
install -D -m 0640 packaging/rpm/relay.yaml %{buildroot}%{_sysconfdir}/tetragon-relay/relay.yaml
install -d -m 0755 %{buildroot}%{_sysconfdir}/tetragon-relay/trust
install -d -m 0700 %{buildroot}%{_sharedstatedir}/tetragon-relay
install -d -m 0700 %{buildroot}%{_localstatedir}/spool/tetragon-relay
install -d -m 2770 %{buildroot}%{_sysconfdir}/tetragon/tetragon.tp.d/relay
# Tetragon configuration the relay owns (C3), drop-ins only.
install -d -m 0755 %{buildroot}%{_prefix}/lib/tetragon-relay/tetragon.conf.d
install -m 0644 packaging/tetragon/tetragon.conf.d/* %{buildroot}%{_prefix}/lib/tetragon-relay/tetragon.conf.d/
install -D -m 0644 packaging/tetragon/tetragon.service.d/50-tetragon-relay.conf %{buildroot}%{_unitdir}/tetragon.service.d/50-tetragon-relay.conf
install -D -m 0644 packaging/tetragon/tetragon.service.d/55-tetragon-relay-upholds.conf %{buildroot}%{_unitdir}/tetragon.service.d/55-tetragon-relay-upholds.conf
install -D -m 0644 packaging/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml %{buildroot}%{_sysconfdir}/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml
install -D -m 0640 packaging/audit/tetragon-relay.rules %{buildroot}%{_sysconfdir}/audit/rules.d/tetragon-relay.rules
# Documentation.
install -D -m 0644 docs/install.md %{buildroot}%{_docdir}/%{name}/install.md
install -D -m 0644 docs/server-contract.md %{buildroot}%{_docdir}/%{name}/server-contract.md
install -D -m 0644 docs/telemetry-contract.md %{buildroot}%{_docdir}/%{name}/telemetry-contract.md
%if %{without lab}
install -D -m 0644 packaging/selinux/tetragon_relay.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/targeted/tetragon_relay.pp.bz2
install -D -m 0644 packaging/selinux/tetragon_relay.if %{buildroot}%{_datadir}/selinux/devel/include/distributed/tetragon_relay.if
%endif

%pre
# The user and group, before %%files assigns them (sysusers.d(5)).
%sysusers_create_compat %{SOURCE1}
:

%post
%systemd_post tetragon-relay.service
%tmpfiles_create %{_tmpfilesdir}/tetragon-relay.conf
# C4: relayd's unit BindsTo=tetragon.service; without that exact unit the
# relay can't start. The pinned tarball's install.sh installs it as
# /usr/lib/systemd/system/tetragon.service.
if [ ! -e %{_unitdir}/tetragon.service ] && [ ! -e %{_sysconfdir}/systemd/system/tetragon.service ]; then
	echo "WARNING: tetragon.service is not installed. Install Tetragon v1.8.0 from its pinned release tarball (install.md) before starting tetragon-relay; relayd's unit binds to tetragon.service." >&2
fi
echo "tetragon-relay: edit /etc/tetragon-relay/relay.yaml, install the trust root in /etc/tetragon-relay/trust/, run 'systemctl daemon-reload', then restart tetragon and start tetragon-relay (install.md)." >&2
:

%preun
%systemd_preun tetragon-relay.service
if [ "$1" -eq 0 ]; then
	# Uninstall (not upgrade): unload every relay-managed policy and the
	# persisted copies, so nothing the relay put in force outlives it
	# (C3). Tetragon reads tetragon.tp.d/relay/ at start; removing the
	# files and restarting Tetragon (below, %%postun) unloads them,
	# including sensors kept by keep-sensors-on-exit (the restart starts
	# with no relay policy, then drops the previous instance's pins).
	rm -rf %{_sysconfdir}/tetragon/tetragon.tp.d/relay/* %{_sysconfdir}/tetragon/tetragon.tp.d/relay/.[!.]* 2>/dev/null || :
fi
:

%postun
%systemd_postun_with_restart tetragon-relay.service
if [ "$1" -eq 0 ]; then
	# Our tetragon.service drop-in is gone: reload, and restart Tetragon so
	# it runs without the relay's options and without relay policies.
	systemctl daemon-reload >/dev/null 2>&1 || :
	systemctl try-restart tetragon.service >/dev/null 2>&1 || :
	if [ -x /usr/sbin/augenrules ]; then /usr/sbin/augenrules --load >/dev/null 2>&1 || :; fi
fi
:

%posttrans
# Pick up the audit rules once the files are in place.
if [ -x /usr/sbin/augenrules ]; then /usr/sbin/augenrules --load >/dev/null 2>&1 || :; fi
:

%if %{without lab}
%pre selinux
%selinux_relabel_pre -s targeted

%post selinux
%selinux_modules_install -s targeted %{_datadir}/selinux/packages/targeted/tetragon_relay.pp.bz2
# ADR 0044 / step-08a-decisions.md J4: the module declares tetragon_t,
# tetragon_exec_t and tetragon_var_run_t. If the system policy already
# declares one (a Tetragon SELinux policy from elsewhere), semodule refuses
# the module ("Re-declaration of type", above) and relayd's Tetragon peer
# and socket checks would rest on someone else's types: fail loudly.
. /etc/selinux/config 2>/dev/null || :
if [ "${SELINUXTYPE:-}" = targeted ] && ! %{_sbindir}/semodule -l 2>/dev/null | grep -qx tetragon_relay; then
	echo "tetragon-relay-selinux: ERROR: the tetragon_relay SELinux module is NOT installed: semodule refused it (its output is above)." >&2
	echo "tetragon-relay-selinux: if it reports a re-declaration of tetragon_t, tetragon_exec_t or tetragon_var_run_t, this host's policy already defines Tetragon's types; see install.md, 'SELinux: Tetragon's types already defined'. relayd will refuse the Tetragon socket until this is resolved." >&2
	exit 1
fi
# Port labels (architecture 8.8). -a fails if the port already has a type
# in the base policy (8443 is http_port_t there), then -m overrides it.
for p in "relay_ctrl_port_t 8443" "relay_otlp_port_t 4317" "relay_spire_port_t 8081"; do
	set -- ${p}
	semanage port -a -t "$1" -p tcp "$2" >/dev/null 2>&1 || semanage port -m -t "$1" -p tcp "$2" || :
done

%postun selinux
if [ "$1" -eq 0 ]; then
	for p in 8443 4317 8081; do
		semanage port -d -p tcp "${p}" >/dev/null 2>&1 || :
	done
	%selinux_modules_uninstall -s targeted tetragon_relay
fi

%posttrans selinux
%selinux_relabel_post -s targeted
%endif

%files
%license README.md
%dir %{_libexecdir}/tetragon-relay
%attr(0755,root,root) %{_libexecdir}/tetragon-relay/relayd
%attr(0755,root,root) %{_libexecdir}/tetragon-relay/relay-probe
%attr(0755,root,root) %{_libexecdir}/tetragon-relay/tetragon-socket-perms
%attr(0755,root,root) %{_systemdgeneratordir}/tetragon-relay-generator
%{_unitdir}/tetragon-relay.service
%{_sysusersdir}/tetragon-relay.conf
%{_tmpfilesdir}/tetragon-relay.conf
%dir %attr(0755,root,root) %{_sysconfdir}/tetragon-relay
%config(noreplace) %attr(0640,root,tetragon-relay) %{_sysconfdir}/tetragon-relay/relay.yaml
%dir %attr(0755,root,root) %{_sysconfdir}/tetragon-relay/trust
%dir %attr(0700,tetragon-relay,tetragon-relay) %{_sharedstatedir}/tetragon-relay
%dir %attr(0700,tetragon-relay,tetragon-relay) %{_localstatedir}/spool/tetragon-relay
%dir %attr(2770,root,tetragon-relay) %{_sysconfdir}/tetragon/tetragon.tp.d/relay
%dir %{_prefix}/lib/tetragon-relay
%dir %{_prefix}/lib/tetragon-relay/tetragon.conf.d
%{_prefix}/lib/tetragon-relay/tetragon.conf.d/*
%dir %{_unitdir}/tetragon.service.d
%{_unitdir}/tetragon.service.d/50-tetragon-relay.conf
%{_unitdir}/tetragon.service.d/55-tetragon-relay-upholds.conf
%attr(0644,root,root) %{_sysconfdir}/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml
%attr(0640,root,root) %{_sysconfdir}/audit/rules.d/tetragon-relay.rules
%doc %{_docdir}/%{name}/install.md
%doc %{_docdir}/%{name}/server-contract.md
%doc %{_docdir}/%{name}/telemetry-contract.md

%if %{without lab}
%files selinux
%{_datadir}/selinux/packages/targeted/tetragon_relay.pp.bz2
%{_datadir}/selinux/devel/include/distributed/tetragon_relay.if
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/targeted/active/modules/200/tetragon_relay
%endif

%changelog
* Sat Nov 28 2026 tetragon-relay maintainers - 0.8.0-0
- Step 8a: first package.
