# cs-smbdirekt

> **ARCHIVED - no further development here.** The SMB server with **SMB Direct (RDMA)** is now part of
> **[cs-team](https://github.com/guenther-alka/cs-team)** (from 0.86): TCP and SMB Direct, simple guest mode
> (`cs-team` without configuration), full mode with LDAP and team cloud, and napp-it integration. Please use cs-team
> for the current version, manuals and releases. This repository stays online as a reference of the last standalone
> state (0.85.2; user and password management of this standalone version was removed, only the guest account is left).

Standalone SMB server for Linux with optional **SMB Direct** (SMB over RDMA). One program and one text file with
settings, meant for tests, guest access and as a simple alternative to Samba or ksmbd.

The same SMB server is part of [cs-team](https://github.com/guenther-alka/cs-team), there with an LDAP server as user
management and optionally a cloud for teams, see [below](#the-same-smb-server-in-cs-team).

**Status: experimental (0.85.2).** For testing and evaluation. Do not use for production data without your own backup.
Features, settings and file formats may change.

Manual (PDF): [English](https://www.napp-it.org/pdf/cs-smbdirekt_manual_en.pdf) · [Deutsch](https://www.napp-it.org/pdf/cs-smbdirekt_handbuch_de.pdf)

## Features

| Feature | State |
|---|---|
| SMB 3.1.1 / 2.1 over TCP, encryption and signing on by default | tested: Linux, Windows |
| SMB Direct iWARP (port 5445) | tested only with siw (software), Linux client |
| SMB Direct RoCEv2 (port 445) | tested only with rxe (software), Linux client |
| SMB Direct with a Windows client | **not tested** |
| Windows ACLs with inheritance, stored by SID | tested |
| Previous Versions from ZFS snapshots, read only | access tested, Explorer tab not verified |
| ZFS shares through the property `sharesmb` | tested |
| Server side copy | tested with Windows |
| Guest account `guest` / `guest`, always active | tested |
| WS-Discovery, Bonjour, Time Machine | built, untested |

Not tested: RDMA hardware, connection aborts, long runs. Over TCP it was slower than ksmbd (earlier run, see manual); software
RDMA (siw, rxe) is for testing only and was slower than TCP.

## Performance

Two VMs (Debian 12, 4 vCPU, virtio), 1 GB file on a RAM disk, Linux client, 14 December 2026. MB/s write / read,
rounded. The values show ratios, not the performance of real hardware.

| Mode | 0.85.1 | 0.85.2 |
|---|---|---|
| TCP, encrypted (default) | 380 / 193 | 544 / 663 |
| TCP, signed only | 142 / 139 | 172 / 181 |
| TCP, no signing, no encryption | 493 / 685 | 841 / 1252 |
| SMB Direct iWARP (siw), encrypted | 80 / 83 | 92 / 110 |
| SMB Direct iWARP (siw), signed only | 63 / 84 | 69 / 95 |
| SMB Direct iWARP (siw), unprotected | 138 / 203 | 151 / 216 |

SMB Direct was measured with software RDMA only, this says nothing about RDMA adapters. With the Linux client it only
makes sense unprotected (`CS_SMB_RDMA_PLAIN=1`, isolated networks).

New in 0.85.2: fewer memory copies for encryption and RDMA, AES-NI for signing, buffers are reused, memory is cleaned
up less often (`GOGC=400`; the environment variable `GOGC` takes precedence). Peak memory with four parallel copies was
28-71 MB (0.85.1: 35-66 MB).

## Requirements

Linux x86-64 (tested: Debian 12), root, TCP port 445 free (stop Samba, ksmbd or the SMB server of cs-team). For SMB
Direct: `rdma-core librdmacm1 libibverbs1 iproute2` and an RDMA adapter or software driver. Optional: OpenZFS.

## Download

[Releases](https://github.com/guenther-alka/cs-smbdirekt/releases), Linux x86-64:

- `cs-smbdirekt-linux-amd64` with SMB Direct (glibc 2.36 or later, e.g. Debian 12; packages `librdmacm1 libibverbs1`)
- `cs-smbdirekt-linux-amd64-tcp` static, TCP only
- `checksums.sha256`

The first two parts of the version number follow cs-team.

## Build and start

```
apt install gcc libibverbs-dev librdmacm-dev          # Go 1.26 or later from go.dev
CGO_ENABLED=1 go build -o cs-smbdirekt .              # with SMB Direct
CGO_ENABLED=0 go build -o cs-smbdirekt .              # TCP only

./cs-smbdirekt                                        # first start asks the settings, then runs the server
./cs-smbdirekt setup                                  # change the settings
./cs-smbdirekt share add pub /tank/pub guest          # guest | read | root | files (files: only with CSTEAM_DIR)
./cs-smbdirekt share list
```

Settings are in `cs-smbdirekt.cfg` next to the program (`-c <file>` for another one), password hashes and domain SID
in `cs-smbdirekt.data/`. Keep both readable by root only and include them in your backup.

## Users, shares, permissions

- Standalone there is only the account `guest` (password `guest`). Users and passwords: use cs-team, or `CSTEAM_DIR`
  (users read from a cs-team data folder).
- ZFS filesystems are shared through ZFS: `zfs set sharesmb=on tank/data` (share `tank_data`), guest share with
  `zfs set cs:smbmode=guest tank/pub`. `SHARE=name,mode,path` lines are for other folders.
- **ACLs from Windows clients:** Explorer *Properties > Security*.
- **ACLs from Linux clients:** `smbcacls` (names) or `getcifsacl` / `setcifsacl` (SIDs; use `-A` for Deny entries).
- ACLs are stored in `<share>/.csteam/acl.json`. They are enforced by this server only, local access and NFS follow
  the Unix rights.

## SMB Direct

iWARP is recommended: it runs over normal Ethernet. RoCEv2 needs a practically lossless network (PFC/DCB).

```
modprobe siw; modprobe rdma_ucm                       # test without RDMA hardware
rdma link add siw0 type siw netdev eth0
# cs-smbdirekt.cfg:  CS_SMB_RDMA=1    (RoCEv2: also CS_SMB_RDMA_LISTEN=:445)
mount -t cifs //server/data /mnt -o rdma,vers=3.1.1,username=alice
```

The Linux client uses RDMA read/write only without signing and encryption (`CS_SMB_RDMA_PLAIN=1`, isolated networks
only).

## The same SMB server in cs-team

**[cs-team](https://github.com/guenther-alka/cs-team)** contains the same SMB server (cs-smbdirekt was cloned from it), with its
own **LDAP server as user management** (users and groups managed in a web interface, usable by other computers) and
**optionally a cloud for teams**: files (WebDAV), calendar (CalDAV), Calc, Text, tasks, chat and video. It runs on
Windows, Linux, macOS, FreeBSD, illumos and Solaris. It has no SMB Direct.

Use cs-team if you need user management or team collaboration, cs-smbdirekt if you need a plain SMB server on Linux
or SMB Direct.

With `CSTEAM_DIR` cs-smbdirekt reads users, groups, passwords, shares and domain SID from a cs-team data folder (read
only); the SMB server of cs-team must then be off. This mode is tested with a copy of older cs-team data only.
Comparison and migration: manual chapter 12.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
