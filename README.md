# Constellation

See what is actually deployed on your server.

Most server tools assume they created the machine. Control panels want a fresh
install, deploy platforms want to provision it themselves, and monitoring tools
show you graphs rather than inventory. Constellation takes the opposite approach:
point it at a server that already exists and it tells you what is running there.

For every site it finds, it reports the folder, the runtime and version, the
database and its size, the service behind it, disk usage, TLS expiry and the
current commit.

![Constellation dashboard](docs/screenshot.png)

## What it shows

- **Sites** discovered from your nginx configuration, with domains and document roots
- **Runtimes**, including PHP-FPM pool, version, process manager and live worker counts
- **Databases** for each site, with size, table counts and the largest tables
- **Database accounts**, showing which login can reach which database and at what level
- **System accounts**, with shells, sudo, SSH key fingerprints, password state and last login
- **SSH policy**, as sshd actually resolves it, not as the config file appears to read
- **Services**, with state, memory and CPU time from systemd
- **Certificates**, with days remaining
- **Git**, with the deployed commit and whether the working tree is dirty
- **Pending updates**, split into security and ordinary, with anything a full upgrade would remove
- **Notes**, such as unused PHP-FPM pools, databases no site references, and expiring certificates

## Browsing and updating

The inventory above is read-only and always available. Three further
capabilities are switched off unless you name them, because each one widens what
a stolen password is worth:

```sh
sudo constellation serve --allow data,files,updates
```

| Capability | Adds | Off by default because |
|---|---|---|
| `data` | Reading rows out of any database it found | Rows are where your customers live |
| `files` | Reading the contents of files | Config files hold credentials |
| `updates` | Installing package updates | It changes the machine |

Without them you can still browse table structure, indexes and relationships,
and walk the filesystem to see names, sizes, owners and permissions. Only the
contents are withheld.

What stays true whatever you switch on:

- **No free-form SQL.** Table and column names are pattern checked and confirmed
  against the schema, then the query is assembled server side. There is no field
  anywhere that accepts SQL.
- **Only databases the inventory found.** You cannot point it at an arbitrary
  path and have it read as a SQLite file.
- **Columns that name a credential are masked** before the value leaves the
  database, so `password_hash` never reaches the browser at all.
- **File browsing is an allowlist**, defaulting to `/var/www`, `/etc`,
  `/var/log`, `/opt`, `/srv` and `/home`. Symlinks are resolved before the
  check, so a link out of an allowed folder does not escape it.
- **Private keys are never readable**, whatever the flags say. Values in `.env`
  files are masked, and credential-looking assignments are masked in any file.
- **Updates are a fixed set of verbs.** Package names are pattern checked and
  must already be offered by apt, so this cannot install something new. apt is
  asked what it would do first, and Constellation refuses to continue if the
  answer includes removing a package, unless you confirm that specifically.
- **Changes are audited** to `/var/log/constellation/audit.log` and the journal.

Installing updates needs the systemd sandbox relaxed, since apt rewrites `/usr`
and `/etc`. `deploy/constellation.service` explains exactly what to change.

## Install

Download a binary from the releases page, or build it yourself:

```sh
git clone https://github.com/brian0h3c/constellation
cd constellation
make build
```

Run it, with your provider settings in the environment:

```sh
sudo -E ./constellation serve --listen 127.0.0.1:8787
```

Then open http://127.0.0.1:8787 and sign in. See
[Authentication](#authentication) for the settings it needs; it will not start
without them.

To print the inventory as JSON instead:

```sh
sudo constellation collect
```

## Running it as a service

```sh
sudo install -m 0755 constellation /usr/local/bin/constellation
sudo install -m 0644 deploy/constellation.service /etc/systemd/system/
sudo systemctl enable --now constellation
```

Put it behind your existing web server if you want to reach it remotely:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
}
```

## Authentication

Constellation binds to localhost by default, and always requires an OpenID
Connect provider. It will not start without one.

Register an exact callback URL ending in `/auth/callback`
and request `openid email`. Configure the immutable `sub` belonging to the one
administrator who may enter; email is used only as the audit label.

```sh
CONSTELLATION_OIDC_ISSUER=https://id.example.com \
CONSTELLATION_OIDC_CLIENT_ID=cli_example \
CONSTELLATION_OIDC_CLIENT_SECRET=... \
CONSTELLATION_OIDC_ADMIN_SUBJECT=sub_example \
CONSTELLATION_OIDC_REDIRECT_URL=https://server.example.com/auth/callback \
constellation serve
```

Keep the client secret in a root-owned `0600` environment file inside a `0700`
directory when running under systemd. Sessions last 12 hours and are invalidated
whenever the process restarts. Signing out ends only the Constellation session;
it does not sign the person out of the identity provider or other applications.

There is no unauthenticated mode and no password login. The server refuses to
start without a provider, including on loopback, because a tunnel is a network
too and this service can read any file and change installed software. A shared
password is a poor fit for that: everyone holds the same one, it is rarely
rotated, and the audit log cannot say who used it.

The audit log names only a subject verified through the provider. A proxy header
is never trusted for identity, since anyone able to reach the port could set it.

If your provider supports back-channel logout, register
`https://your.server/auth/backchannel-logout`. It accepts a signed
`logout_token` over POST and ends the one session that token names. The endpoint
is deliberately unauthenticated, because it is called server to server with no
browser and no cookie, so the token's signature, issuer, audience, type, event,
absent nonce, age and single use are what make it trustworthy. Treat it as a
prompt to end a session early rather than as a guarantee: delivery is one
attempt, and a notice that is missed is not resent.

## Why it needs root

Reading pool configuration, systemd state and MySQL metadata requires
privileges. Inventory collection only reads. When the optional `updates`
capability is on, the fixed update API can run the guarded apt operations
described above.

Credentials are never collected. Any configuration key whose name looks like a
secret, such as anything containing `PASSWORD`, `SECRET`, `KEY`, `TOKEN` or
`DSN`, is dropped before the inventory is built. Database passwords are never
read, and the MySQL connection uses local socket authentication.

## Requirements

- Linux with systemd
- nginx, for site discovery
- Optional: `mysql` client for database details, `sqlite3` for SQLite schemas, `git` for commit information

Anything missing is simply left out of the report.

PHP-FPM statistics are read directly from the pool socket over FastCGI, so you
do not need to publish a status page through your web server. The pool does need
`pm.status_path` set for those numbers to appear.

## Building

```sh
make build          # build for this machine
make build-linux    # static linux/amd64 binary
make release        # binaries for linux amd64 and arm64
make check          # fmt, vet and build
```

Runtime builds are static. The source uses Go's OAuth2 and OIDC modules for
identity-provider discovery, PKCE, and signed ID-token verification.

## Status

Early. It reads nginx, PHP-FPM, MySQL, SQLite and systemd today. Apache,
PostgreSQL and Docker are not supported yet.

## License

MIT
