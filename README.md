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
- **Services**, with state, memory and CPU time from systemd
- **Certificates**, with days remaining
- **Git**, with the deployed commit and whether the working tree is dirty
- **Notes**, such as unused PHP-FPM pools, databases no site references, and expiring certificates

## Install

Download a binary from the releases page, or build it yourself:

```sh
git clone https://github.com/brian0h3c/constellation
cd constellation
make build
```

Run it:

```sh
sudo ./constellation serve --listen 127.0.0.1:8787
```

Then open http://127.0.0.1:8787.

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

Constellation binds to localhost by default and has no authentication, on the
assumption that you will reach it over an SSH tunnel or put your own
authentication in front of it.

If you expose it directly, turn on basic auth:

```sh
CONSTELLATION_USERNAME=admin CONSTELLATION_PASSWORD=... constellation serve
```

Prefer the environment variables over the flags, since flags are visible in the
process list.

## Why it needs root

Reading pool configuration, systemd state and MySQL metadata requires
privileges. Constellation only ever reads. It runs no commands on your behalf,
changes no configuration, and has no write API.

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

There are no dependencies beyond the Go standard library.

## Status

Early. It reads nginx, PHP-FPM, MySQL, SQLite and systemd today. Apache,
PostgreSQL and Docker are not supported yet.

## License

MIT
