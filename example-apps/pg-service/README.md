# pg-service

A notes API on PostgreSQL, on zig-libs' [`pg`](../../modules/pg/),
[`pgpool`](../../modules/pgpool/), [`pgmigrate`](../../modules/pgmigrate/),
[`http`](../../modules/http/) and [`router`](../../modules/router/): the
schema is migrated at start, requests share a connection pool, and notes are
created, read, updated and deleted over HTTP. No libpq and no other system
library: the binary speaks the PostgreSQL protocol itself.

It is the shape of most small services: start here when the task is "an HTTP
API that keeps its data in PostgreSQL".

## Get it

Take this directory and nothing else — it is a self-contained project, and the
rest of the collection arrives as a pinned dependency, not as a checkout:

```sh
curl -L https://github.com/zaxified/zig-libs/archive/refs/tags/2027-01-01.tar.gz \
  | tar -xz --strip-components=2 'zig-libs-2027-01-01/example-apps/pg-service'
cd pg-service
```

## Build and run

```sh
./init.sh                      # fetch the pinned zig-libs, build zig-out/bin/pg-service (ReleaseSafe)
DATABASE_URL='host=127.0.0.1 user=app password=secret dbname=app' ./zig-out/bin/pg-service --port 8083

curl -d '{"body":"milk"}' http://127.0.0.1:8083/notes            # 201 {"id":1,"body":"milk"}
curl http://127.0.0.1:8083/notes                                 # 200 [{"id":1,"body":"milk"}]
curl http://127.0.0.1:8083/notes/1                               # 200
curl -X PUT -d '{"body":"oat milk"}' http://127.0.0.1:8083/notes/1
curl -X DELETE http://127.0.0.1:8083/notes/1                     # 204

./smoke.sh                     # all of the above against a PostgreSQL server in a container
```

`DATABASE_URL` is a libpq connection string, in either form
(`host=… user=…` or `postgresql://user:password@host/db`).

## What to read in `src/main.zig`

| Part | Where | Module |
|---|---|---|
| SQL files embedded in the binary, order and names checked at compile time | `schema`, `main` | `pgmigrate` |
| Migrations applied before the server listens; several instances may start at once | `main` | `pgmigrate` |
| One pool for the process, `acquire` with a timeout, the connection released before the answer is written | `select` | `pgpool` |
| Parameterised statements (`$1`) with a statement timeout | `select`, `serve` | `pg` |
| The connection string parsed as libpq parses it; a connect timeout set when the string has none | `main` | `pg` |
| Routes with a path parameter, the application state behind the router | `main`, `serve` | `router`, `http` |

A new migration is the next numbered file in `src/schema/` and a new line in
`schema`. Versions run 1, 2, 3 … without a gap, which the compiler checks; a
file changed after it was applied is refused at the start, because the
database keeps each file's checksum.

## What `smoke.sh` checks

It starts PostgreSQL in a container (podman; the server is removed at the
end), runs the service against it and asks over HTTP: create and read back,
update, delete; malformed JSON is 400, a body over 64 KiB is 413, an id that
is not a number is 404; a text that would be SQL if it were pasted into the
statement comes back unchanged and the table is still there; after a restart
the migration is not applied a second time and the notes are still listed.

Without podman, name a throwaway database of your own:
`SMOKE_DATABASE_URL='host=… dbname=scratch' ./smoke.sh`.

## Limits

- The `PG*` environment variables, the service file and the password file are
  not read: everything is in `DATABASE_URL`. (`pg.Config.fromConninfo` takes
  an environment; this app passes none.)
- libpq's default `sslmode=prefer` does not authenticate the server. Across a
  network add `sslmode=verify-full` and a root certificate.
- The list returns the first 1000 notes; there is no paging.
- A database error answers 500. A pool with no free connection for 5 s, or a
  statement over 10 s, answers 503. Migrations have no time limit.
- Plain HTTP on the loopback address, no authentication: see
  [`http-service`](../http-service/) for the middleware a public service needs
  and [`tls-static-site`](../tls-static-site/) for TLS.
