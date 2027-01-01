# crowdsec: tools

| File | What |
|---|---|
| `live.zig` | the module against a real daemon in a container: `zig build live-crowdsec` |
| `acquis-http.yaml` | for users: opens the daemon's HTTP data source for `crowdsec.Events` |
| `00-zig-libs-message.yaml` | for users: the parser that takes a log line out of `{"message": "…"}`; it has to sort before `non-syslog.yaml` |

`live.zig` needs `podman`, the ports 18080 and 18081 of 127.0.0.1, and the internet: the image
`docker.io/crowdsecurity/crowdsec:latest`, and CrowdSec's hub, from which the container installs its nginx parser and
HTTP scenarios. The central API is off (`DISABLE_ONLINE_API`), so the container sends nothing about anybody and gets no
blocklist. **Never commit a capture of a daemon that is connected to the central API**: its addresses may not be handed on.

## What a live daemon answers

The stand-in of `src/lapi_test.zig` answers in the forms below, seen at CrowdSec v1.8.3
(`docker.io/crowdsecurity/crowdsec`, digest `sha256:e89986940647f740f7ffd617e2d46d1a4032538bd1a9b3c24c94efb750093bda`) on
2027-01-01.

- **`GET /v1/decisions/stream`**, header `X-Api-Key`: `200`, chunked, `{"new": [...], "deleted": [...]}`, empty lists where
  there is nothing. A decision: `{"duration":"3h59m58s","id":1,"origin":"cscli","scenario":"…","scope":"Ip","type":"ban","uuid":"…","value":"192.0.2.10"}`.
  `duration` is what is left, in Go's form; in `deleted` it is `0s` or negative. Wrong key: `403`.
- `startup=true` gives everything, and in `deleted` also what ended some time ago. `startup=1` is not understood.
- Without `dedup=false` only the longest of several decisions about one value is said, and when that one is deleted,
  **nothing** is: neither its end nor the one that is left.
- A deletion is said again in several answers. Unknown parameters are ignored without an error.
- The state is kept for each key and source address.
- **`POST /v1/usage-metrics`**: `201`; asks for `version`, `utc_startup_timestamp`, and in each item `name`, `unit`, `value`.
- **`POST /v1/watchers/login`**: `200` `{"code":200,"expire":"…","token":"…"}`, for an hour; `401` otherwise.
- **`POST /v1/alerts`**, `Authorization: Bearer`: `201` `["13"]`. An alert that lacks one of twelve fields is a **`500`** with a
  list of them. With `"remediation":true` the default profile adds a ban of 4 hours, without it none; an alert with
  decisions of its own gets no other.
- **The HTTP data source** takes a stream of JSON values, each of which becomes one log line as it is written, with its
  quotes and braces; anything else is a `400`. `401` without the header, `413` above `max_body_size`.
