# cybercop-agent

The server agent of HT CYBERCOP (the "Watcher"). It runs on a Linux or Windows server, collects an inventory and sends
it to the control centre over HTTPS. It only reads and reports: it never changes anything on the server and opens no
ports.

## What it collects

Linux:

- operating system and kernel versions;
- installed packages with versions (dpkg or rpm), including the source package — the control centre matches them
  against the security advisories of the distribution itself (with [Trivy](https://github.com/aquasecurity/trivy));
- running services, listening ports with the owning process and the full path of its program (as the kernel shows
  it, with « (deleted)» when the file was removed or replaced), Docker images (one read-only request to the Docker
  socket, like the package list, and only when the Docker daemon is already running — a stopped Docker is reported
  as installed, not running, and is never woken up through its socket; the agent's user does not need to be in the `docker` group — that would give the
  networked part full control over Docker; if you added it, remove it: `sudo gpasswd -d cybercop-agent docker`);
- versions of site engines (WordPress with plugins, Joomla, Drupal);
- key exchange settings as they are, once a day: the `kexalgorithms` line of `sshd -T` and the `KexAlgorithms` lines
  of its files, the `ssl_ecdh_curve` lines of the nginx configuration (read from the files, following `include`),
  `tls_eecdh_auto_curves`, `smtpd_tls_eecdh_grade`, `tls_ffdhe_auto_groups` and the version from Postfix's `postconf`,
  the `Groups` lines of `openssl.cnf` and of the system crypto policy, and the policy name. Each value is one line of
  at most 200 characters with its file and line number, never the whole file. The agent does not judge them and
  opens no connections for this: what they mean for post-quantum key exchange is decided by the control centre;
- signs of a break-in: new users (name, uid, home folder, shell) and who is in the `sudo`, `wheel` or `admin` group,
  new SSH keys (fingerprint and the `authorized_keys` file, never the key itself or its comment), scheduled tasks
  (cron: file, schedule, the user it runs as, program path and a hash of the line), systemd timers with the unit they
  start, systemd services (the loaded ones and the enabled ones not loaded yet; instances of a template once, under
  the template name; short-lived run-time services are skipped) with their file, the user they run as, program path
  and a hash of the whole command, users' own services from `~/.config/systemd/user` and `/etc/systemd/user` (read
  from the files), new listening ports, and when the package database last changed (so a change right after a
  package update can be told apart). Never the arguments of a command: the control centre sees that a task or a
  service now runs another program, other arguments or as another user;
- kernel modules: the loaded ones (`/proc/modules`: name, size, which modules use it, state, taint flags) and the
  built-in ones (`modules.builtin` of the running kernel, as it is);
- what the package manager sees, with the inventory: the versions its lists offer for the installed packages and
  which list or repository each comes from (on Ubuntu with the staged rollout percentage, `Phased-Update-Percentage`),
  the packages on hold, when the lists were last updated. apt: the downloaded lists are read directly, and Ubuntu
  Pro's own lists (`/var/lib/ubuntu-advantage/apt-esm`) when they are there. dnf: dnf itself is asked, offline
  (`dnf -C repoquery`), on a copy of its cache made in the collector's private temporary folder, because dnf wants to
  write next to its cache; nothing is written to the system's cache. Both are read again only when the lists or the
  installed packages change;
- package sources and automatic updates, as they are: `/etc/apt/sources.list` and `sources.list.d`, `/etc/dnf/dnf.conf`
  and `/etc/yum.repos.d` line by line (without empty and comment lines, each line cut to 500 characters); the
  `APT::Periodic` and `Unattended-Upgrade` lines of `apt-config dump`, the dnf-automatic or yum-cron settings, and
  whether the update timers and services are enabled and running. Never read: apt's `auth.conf` and `auth.conf.d`.
  If a source line or a `.repo` file holds a login, a password or a token, the agent does not cut it out: the control
  centre drops logins, passwords, tokens and address parameters on receipt and never stores or shows them;
- Ubuntu Pro: `/var/lib/ubuntu-advantage/status.json` without the account's and the contract's name and number. Never
  read: Ubuntu Pro's `private` folder (its tokens).

Windows:

- system version and build;
- installed programs (as «Programs and Features» lists them), services, listening ports with the owning process and
  the full path of its program (without the `\\?\` prefix, with long names instead of short 8.3 ones);
- missing system updates, asked from Windows itself (Windows Update, or the organisation's WSUS server if a policy
  says so); only the search runs, nothing is downloaded or installed. The control centre looks up which
  vulnerabilities each update fixes in Microsoft's Security Update Guide. For third-party programs only the list is
  kept;
- if the OpenSSH server is installed: the `kexalgorithms` line of `sshd -T` and the `KexAlgorithms` lines of
  `sshd_config`, once a day, as on Linux;
- the automatic update policy as it is: the values of the Windows Update policy keys
  (`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` and its `AU` key), the WSUS address too — the control
  centre drops logins and address parameters from it on receipt;
- signs of a break-in: new users (and who is an administrator), new Task Scheduler tasks, new services, new
  listening ports. Tasks and services as name, program path and a hash of the whole command, never the arguments:
  the control centre sees that a task or a service now runs another program, other arguments or under another
  account.

Both: the server's clock in each heartbeat (so the control centre can tell when it is off), the path of the agent's
own file and its SHA-256, so the control centre can tell the agent's own user,
service and task (the installer created them, the file matches a signed release) from look-alikes.

Windows also: installed application compatibility databases (`sdbinst`): GUID, path, SHA-256 and what is inside —
which programs they apply to, which shims, whether they make programs load other code.

On Linux all of this is read by the collector (see «What it installs»), on Windows by the SYSTEM task; the part that
talks to the network only sends it.

Password guessing (on Linux SSH, mail — Postfix, Dovecot, Exim — and FTP — vsftpd, ProFTPD, Pure-FTPd; on Windows
RDP and SSH): the agent reads only the new log records since its last pass (the systemd journal, or the syslog files;
the servers' own logs — Exim's main log, ProFTPD's and vsftpd's logs — and wtmp for ProFTPD's logins; on Windows the
Security, RDP and OpenSSH event logs), keeps counters — not log lines — for 48 hours and every 15 minutes sends a
summary: per service, attempts, the number of distinct addresses and user names, logins after a series of failures,
locked accounts. A login after a series of failures counts only from a network (IPv4 /24, IPv6 /64) the account has
not logged in from within 90 days; these networks stay on the server (on Linux in the collector's folder, on Windows
in the agent's state folder). To know them from
the start, on its first start the agent reads once the old logs still on the server (rotated and `.gz` ones too) for
successful logins only. Addresses with 10 or more failures within an hour, and no successful login from them, are
sent for the shared list of attacking addresses. Addresses with counts and the user names tried (for mail, sending
and receiving apart) are sent only when the server's owner asks for them in the control centre. A server that is not
installed costs nothing: its files do not exist and the journal filter does not match. The time of a record is taken
from the record itself (its own zone, or the server's zone when the line has none) if it is within the last hour,
otherwise the time of the pass.

vsftpd with its default settings on Red Hat-like systems writes no line of its own about logins, and in the PAM line
it writes the client's host name instead of its address when the address has one; such attempts are counted in the
summary without an address (no series, no shared list). With `dual_log_enable=YES` (or `xferlog_std_format=NO`) vsftpd
writes its own log with addresses and logins; on Red Hat-like systems `reverse_lookup_enable=NO` keeps the address in
the PAM line (logins are still not seen there).
The agent tells the control centre when vsftpd is installed without its own log (by its settings), and the client
sees a hint there.

Measured cost on small servers: a pass 11–30 ms of processor time, no disk reads, 2–3 KB of state; the one-time
reading of old logs about 0.5 s for a few MB, and about 2 s of wall time for 3 million lines (320 MB of text).

## What it never collects

Whole files (only the lines described above), databases, private keys, traffic, apt's `auth.conf` files and Ubuntu
Pro's tokens. Passwords are never looked for; one written into a package source line reaches the control centre,
which drops it on receipt (see above).

## When the control centre answers «revoked»

The agent pauses instead of stopping: it collects and sends nothing, except one empty signed request every 3 hours to
ask again (after 30 days of pause, once a day; it never gives up). When the control centre answers normally, the agent
goes back to work by itself and takes an offered update at once. The pause survives a restart: at every start of the
service the agent asks once at once. An agent that was really revoked sends nothing but these empty requests; to
remove it for good, uninstall it (below).

## Install

Take the installer from this repository, pinned to a release tag, and run it with the one-time code from the
control centre:

    curl -fsSL https://raw.githubusercontent.com/alsaut1/agentCyberCop/vX.Y.Z/dist/install.sh | sudo sh -s -- CODE

Compare the command shown in the control centre with this one: the installer must come from this repository, not
from the control centre. Only the version number, checksum and signature are taken from the control centre. The
installer downloads the agent, computes its SHA-256 itself and installs it only if

- the Ed25519 signature verifies with one of the release keys written in `dist/install.sh` (main and spare); the
  maintainer signs releases offline, the control centre has no signing key;
- the version is not older than the installer's own (`MIN_VERSION`), so an old signed version cannot be pushed.

The signature is checked with `openssl` (OpenSSL 3: Debian 12+, Ubuntu 22.04+, RHEL 9 family). On the RHEL 8 family
OpenSSL 1.1.1 cannot check Ed25519, so the installer needs `python3-cryptography` from the distribution's own
repository. It explains why and installs it only after you agree (a question in the terminal, or
`--install-python3-cryptography` in advance); without your consent it stops.

What it installs (the unit texts are part of the signed agent file; `cybercop-agent setup` writes them, the installer
calls it):

- `/usr/local/bin/cybercop-agent` and the system user `cybercop-agent`;
- `cybercop-agent.service`, under `cybercop-agent` **without any extra rights**: it talks to the control centre, sends
  what the collector has gathered and downloads updates (download and check only). State folder
  `/var/lib/cybercop-agent`, only for this user;
- `cybercop-agent-collector.service` with `cybercop-agent-collector.timer`, every minute: the collector. It runs as
  **root with reduced rights and never uses the network** (only local sockets are allowed: systemd, the journal,
  Docker). Of root's rights it keeps two: `CAP_DAC_READ_SEARCH`, to read other users' files (package databases,
  crontabs, `authorized_keys`, login logs, site files), and `CAP_SYS_PTRACE`, to see which process owns each listening
  port. While it holds `CAP_SYS_PTRACE` it could also read other processes' memory (`/proc/<pid>/mem`); it does not,
  and it drops this right right after reading the port owners, before anything else is collected, so the programs it
  starts (journalctl, systemctl, rpm, dnf) do not get it either. It can read the kernel's module folder
  (`/usr/lib/modules`, for the list of built-in modules) but cannot load modules: `CAP_SYS_MODULE` is not among its
  rights. The system file tree is read-only for it except its own
  folder `/var/lib/cybercop-agent-collector`; same memory and processor limits as the agent; a helper
  it runs (`dnf`) that hits the memory limit is stopped alone, and the inventory goes without what it would have given. From the agent's folder
  it reads only the intervals and whether «Check now» or password guessing details were asked for, never follows links
  there and runs nothing from it. Collection rates are those of the agent before 0.8.0: login logs every minute, signs
  of a break-in every 15 minutes, the inventory every 6 hours, after packages change, or on «Check now»;
- `cybercop-agent-update.service` and `.path`, root: started when the agent has downloaded and checked a new signed
  version — it checks the signature again on its own copy and installs only a newer signed version — or when the
  agent asks for its units to be put in place (the request carries nothing else).

When the collector has sent nothing fresh for a while, the agent does not send empty lists instead: its heartbeat
tells the control centre, and the server's owner is notified after 30 minutes.

From an earlier version the agent switches over by itself after the self-update: the collector's units first, the
login-log position moved over (nothing is read twice), one collector run, and only then the agent's own unit loses
its rights. If any step fails — also if the agent does not come up or does not see the collector's files within 90 s
— everything is put back as it was, the agent keeps collecting the old way, the control centre sees why, and the switch
is tried again after 6 hours.

Remove the agent: `sudo sh install.sh --uninstall`, then revoke it in the control centre.

The installer checks can be run in containers with the public test key: `tools/test-install/run.sh` (podman).

## Install on Windows

Windows Server 2016, 2019, 2022 and 2025, 64-bit. Windows 10 and 11 are not supported. On a real machine only Windows
Server 2025 has been checked so far.

In PowerShell run as Administrator, with the one-time code from the control centre:

    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/alsaut1/agentCyberCop/vX.Y.Z/dist/install.ps1))) -Code CODE

As on Linux, the installer comes from this repository and checks the agent's SHA-256 and Ed25519 signature itself
with the release keys written in `dist/install.ps1`; the version must not be older than the installer's own
(`$MinVersion`). Windows has no built-in Ed25519, so the check is written out in the installer (RFC 8032) and tested
against the RFC test vectors and against signatures that must be refused: `tools/test-install/ed25519-vectors.ps1`.

What it installs:

- `C:\Program Files\CybercopAgent\cybercop-agent.exe`;
- the service `CybercopAgent`, under its own unprivileged account `NT SERVICE\CybercopAgent`: it talks to the control
  centre and downloads updates (download and check only);
- the scheduled task `CybercopAgent`, every 5 minutes as SYSTEM: collects what needs administrator rights (Windows
  Update, owners of listening ports, all scheduled tasks) and installs an update only after checking its signature
  again. It never uses the network;
- the state folder `C:\ProgramData\CybercopAgent`, readable only by SYSTEM, Administrators and the service account.

**The agent is not signed with a publisher (Authenticode) certificate**, so some antivirus programs may block or delete
it. Before installing, add both folders to the antivirus exclusions, for Microsoft Defender:

    Add-MpPreference -ExclusionPath "C:\Program Files\CybercopAgent","C:\ProgramData\CybercopAgent"

To check the file yourself after installation, compare its checksum with the one shown in the control centre next to
the command (it is also the `sha256` that `agent-api/v1/release?arch=windows-x86_64` returns):

    (Get-FileHash "C:\Program Files\CybercopAgent\cybercop-agent.exe").Hash

Remove the agent: the same command with `-Uninstall` instead of `-Code CODE`, then revoke it in the control centre.

The installer checks on a test Windows machine, with the public test key: `tools/test-install/windows/run.sh`.

## Build

    rustup target add x86_64-unknown-linux-musl
    cargo build --release --target x86_64-unknown-linux-musl

The result is one static file without dependencies.

Windows, from Linux with [cargo-xwin](https://github.com/rust-cross/cargo-xwin) (Microsoft's compiler libraries; their
licence permits building open-source applications):

    rustup target add x86_64-pc-windows-msvc
    cargo xwin build --release --target x86_64-pc-windows-msvc

`dist/release.sh` builds both.

    cybercop-agent inventory   # print the inventory as JSON, nothing is sent

## License

Apache License 2.0, see `LICENSE`.
