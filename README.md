# cs-smbdirekt

Standalone SMB server for Linux, cloned from the SMB server of cs-team 0.85.0.
Stage 1: SMB over TCP. SMB Direct (RDMA, iWARP) is the next stage.

- Standalone: users and groups of Linux (local or LDAP/sssd), SMB passwords with `cs-smbdirekt passwd <user>`.
- With cs-team (`CSTEAM_DIR`): users, groups, passwords, shares and domain SID are read from the cs-team data
  folder (read only). Linux accounts are not needed; new files get the cs-team uid/gid.
- ACLs: as in cs-team (Windows Explorer security tab), stored in `<share>/.csteam/acl.json`.
  Standalone, a share without ACL file starts with owner, group and mode of its folder. With cs-team it
  behaves like cs-team (without ACL every user has full access).
- Windows 'Previous Versions' from ZFS snapshots (`.zfs/snapshot`), read only.
- The account `guest` (password `guest`) is always active. It only reaches shares of mode `guest`.
- New files belong to the logged in user (0640, folders 0750). ACLs are enforced by this server only;
  local and NFS access follows the Unix rights.
- Runs as root. Never at the same time as the SMB server of cs-team.

## ZFS
Filesystems are shared by the property `sharesmb` (as in cs-team):

    zfs set sharesmb=on tank/data            # share tank_data with ACLs
    zfs set cs:smbmode=guest tank/pub        # guest share (or read, root, off)

OpenZFS on Linux only accepts `sharesmb=on|off`, so guest is set with `cs:smbmode`. Without a Samba
installation `zfs set sharesmb=on` reports "SMB share creation failed"; the property is set anyway.
`SHARE` lines are for folders that are not a ZFS filesystem root. With ACLs, shares must not overlap.

## SMB Direct (RDMA, iWARP)
Build on Linux with cgo (gcc, libibverbs-dev, librdmacm-dev); a CGO_ENABLED=0 build has TCP only.

    CS_SMB_SIGNING=1         # 0 = TCP clients need not sign (use with CS_SMB_ENCRYPT=0): faster, no tamper protection
    CS_SMB_RDMA=1            # listen on :5445 (CS_SMB_RDMA_LISTEN)
    CS_SMB_RDMA_PLAIN=0      # 1 = no signing/encryption on SMB Direct: RDMA read/write, isolated networks only

    modprobe siw rdma_ucm; rdma link add siw0 type siw netdev eth0     # software iWARP, server and client
    mount -t cifs //server/share /mnt -o rdma,vers=3.1.1,username=...

## Use    cs-smbdirekt            # first start asks the settings, then runs the server
    cs-smbdirekt setup      # change the settings
    cs-smbdirekt share add data /tank/data
    cs-smbdirekt passwd alice

Settings are in `cs-smbdirekt.cfg` next to the program (`-c <file>` for another one); passwords and
domain SID in `cs-smbdirekt.data/` (`CS_SMB_DATA`).

Build: `CGO_ENABLED=0 GOOS=linux go build`
