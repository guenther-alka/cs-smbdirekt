# cs-smbdirekt

Standalone SMB server for Linux, cloned from the SMB server of cs-team 0.85.0.
Stage 1: SMB over TCP. SMB Direct (RDMA, iWARP) is the next stage.

- Users and groups: Linux (local or LDAP/sssd). SMB passwords (NT hash): `cs-smbdirekt passwd <user>`.
- ACLs: as in cs-team (Windows Explorer security tab), stored in `<share>/.csteam/acl.json`.
  A share without ACL file starts with owner, group and mode of its folder.
- Mode `guest`: the fixed account `guest` (password `guest`, as in cs-team) and all users, full access without
  ACL. The account `guest` reaches no other share and exists only while there is a guest share.
- New files belong to the logged in user (0640, folders 0750). ACLs are enforced by this server only;
  local and NFS access follows the Unix rights.
- Runs as root. Never at the same time as the SMB server of cs-team.

## Use
    cs-smbdirekt share add data /tank/data
    cs-smbdirekt passwd alice
    cs-smbdirekt serve

Config folder `/etc/cs-smbdirekt` (`-c`): `config.json`, `passwd`, `data/` (domain SID).
`"admins": ["root","@smbadmins"]` may take ownership and change every ACL.

With `"csteam": "/path/to/CS_DIR"` shares, passwords and domain SID are read from cs-team (read only).

Build: `CGO_ENABLED=0 GOOS=linux go build`