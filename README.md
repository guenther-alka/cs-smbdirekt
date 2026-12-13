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

## Use
    cs-smbdirekt            # first start asks the settings, then runs the server
    cs-smbdirekt setup      # change the settings
    cs-smbdirekt share add data /tank/data
    cs-smbdirekt passwd alice

Settings are in `cs-smbdirekt.cfg` next to the program (`-c <file>` for another one); passwords and
domain SID in `cs-smbdirekt.data/` (`CS_SMB_DATA`).

Build: `CGO_ENABLED=0 GOOS=linux go build`
