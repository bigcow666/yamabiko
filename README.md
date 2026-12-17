<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="gui/docs/logo-dark.png">
    <img src="gui/docs/logo.png" alt="yamabiko" height="130">
  </picture>
</p>

**English** | [日本語](README.ja.md)

# yamabiko

**A VPN client for unreliable links.** yamabiko sends all of a computer's
traffic, or only the applications you choose, through a
[tsubasa](https://github.com/AFK-in-RL/tsubasa) tunnel to a server you run,
and decides for each connection whether it goes through the tunnel or straight
out: by address, by application, and by name. It runs on Windows and Linux,
and with less on FreeBSD and macOS (see *Limits*), as one program with one
config
file, and comes with a desktop panel.

tsubasa is what keeps the tunnel usable on a bad path: it rebuilds lost
packets instead of waiting for them, spreads a session over several routes,
and keeps packets out of sizes the path drops. On a real international path,
eight routes with error correction instead of one route without took an echo test
from 21 % lost to 0.033 %.

![The panel: every exit's service mark, the exit in use as a station sign, the lanes and the nodes they are set to, the session's paths as tracks](gui/docs/service.png)

## Getting started

**1. A server.** On a Linux machine you can reach, install `tsubasa-tun` from
[tsubasa](https://github.com/AFK-in-RL/tsubasa)
(an archive of its releases, or
`go install github.com/AFK-in-RL/tsubasa/cmd/tsubasa-tun@latest`) and run it
as root:

```sh
TSUBASA_PASSWORD='a long random secret' \
  tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -obfs -streams
```

Add `-multi` to serve more than one client; each then needs a `tun-addr` of
its own. tsubasa's
[`deploy/exit.toml.example`](https://github.com/AFK-in-RL/tsubasa/blob/main/deploy/exit.toml.example)
is this command as a config file, each line explained, beside the
`yamabiko.toml` that goes with it; its `deploy/systemd/` has a unit to keep
the server running.

**2. A config file**, `yamabiko.toml`, on your computer:

```toml
password = "a long random secret"     # or leave it out and set TSUBASA_PASSWORD
exits    = ["home=server.example:15300"]
tun-addr = "10.9.0.2/24"
control  = "127.0.0.1:9301"           # for the panel

[fec]
enabled = true

[obfs]
enabled = true
```

**3. Run it.** Take yamabiko from an archive of the
[releases](https://github.com/AFK-in-RL/yamabiko/releases), or build it (see
*Build* below), then run it with
administrator rights, which creating the network adapter needs:

- **Windows:** put `wintun.dll` from <https://www.wintun.net> next to
  `yamabiko.exe`, then, in a terminal opened as Administrator:
  `yamabiko.exe -config yamabiko.toml`
- **Linux, FreeBSD:** `sudo yamabiko -config yamabiko.toml`
- **macOS:** `sudo yamabiko -config yamabiko.toml`. The adapter there is
  new: see *Limits*.

All traffic now goes through the tunnel, except domestic addresses, which stay
on your ordinary connection (`route.china-direct`), and names found to be
served domestically (see *How names are sorted*). Without administrator rights,
set `socks-listen = "127.0.0.1:1080"` instead of `tun-addr` and point
applications at that proxy.

[`yamabiko.example.toml`](yamabiko.example.toml) lists every setting with
comments; [deploy/yamabiko-windows.md](deploy/yamabiko-windows.md) has
more on Windows, and `deploy/systemd/` a unit for Linux. The panel is built
from `gui/`; see [gui/README.md](gui/README.md).

## What it does

- **Two ways to run.** A network adapter that carries all IP traffic, which
  needs root or Administrator; or a local SOCKS5 and HTTP-CONNECT proxy, which
  needs no privileges, whose connections a userspace TCP/IP stack carries
  through the tunnel. The SOCKS5 side carries UDP too (UDP ASSOCIATE), for
  games, voice and QUIC in applications that can send UDP through a proxy.
- **Several servers.** List them in `exits` and switch without losing the
  adapter, the routes or DNS: the old tunnel carries traffic until the new one
  is up. When the server in use goes silent for five seconds while there is
  traffic to send, yamabiko moves to the next by itself. `nodes` takes
  `tsubasa://` links instead, each with its own server, password and
  transport. With the adapter, a move to another exit or node needs no
  restart: yamabiko reaches the new one beside the one in use and moves
  only once it answers (it gives up after 20 seconds and stays). New
  connections go to the new one; those under way finish on the old one,
  which is let go once they are done and it has carried nothing for a
  minute, or after ten minutes.
- **Subscriptions.** A URL that serves a list of `tsubasa://` links fills
  `nodes`. Fetching it again replaces what it gave last time and keeps the
  nodes you added by hand.
- **Routing by address.** Domestic addresses have no need of the detour:
  `route.china-direct` keeps a bundled list of mainland China's address
  ranges off the tunnel, `route.direct` does the same for ranges of your
  own, and `route.rules` takes rules such as `cidr,8.8.8.0/24,direct`.
- **Routing by application.** With `[apps]` turned on, each application goes
  into one of three groups: `direct` (not tunnelled), `smart` (tunnelled, and
  its DNS goes to a resolver reached through the tunnel, `apps.smart-dns`, so
  that names which resolve differently by region resolve as they do at the
  server), or `proxy` (tunnelled; the default).
- **Routing by name**, decided at the DNS question; see the next section.
- **Lanes: a rule's own exit.** `[lanes]` names choices of exit, each set to
  one of the nodes (`work = "Osaka-UDP"`), and a rule that ends in a lane's
  name sends what it rules through the tunnel by that node, while everything
  else goes by the node in use. Each lane's node has a session of its own,
  with its own loss measurement, error correction and paths; see *Lanes*.
- **A choice of what carries the tunnel.** `transport = udp | tcp | auto |
  faketcp | faketcp-auto`: `tcp` is a TLS stream for networks that carry no
  UDP; `faketcp` (Linux) gives the packets TCP headers, for networks that
  treat UDP worse than TCP. `paths = 4` uses four routes to the server at
  once.
- **TCP as streams.** Where the server runs with `-streams`, a TCP connection
  ends in yamabiko and the server opens it again, so that one layer
  retransmits instead of two; in a controlled test at 7.5 % loss each way
  that took a download from about 10 to about 32 Mbit/s (tsubasa's *How it
  works* has the measurements). `streams.tcp = false` keeps TCP in packets.
  UDP stays in packets, where error correction protects it.
- **A local control address.** `control` serves `/status`, `/switch`,
  `/config`, `/connections`, `/nodes`, `/subscription`, `/logs` and `/quit`
  over HTTP, to programs on this machine only: a request from another address,
  with another `Host`, or from a web page's script is refused. `metrics`
  serves JSON and Prometheus figures.
- **A desktop panel.** The panel in `gui/` shows which exit is in use and how
  each is doing, the traffic of the last two minutes, the log, the settings
  and the subscription, and starts, stops and restarts yamabiko when the two
  are installed side by side. The elevated yamabiko process owns the adapter
  and the routes; the panel only talks to it.

## How names are sorted

In adapter mode, yamabiko reads the DNS questions applications ask, and
decides for each name, before the application connects, whether it goes
through the tunnel.

- **Rules come first.** `route.rules` takes rules about names:
  - `suffix,example.com,direct`: the name and every name under it
  - `domain,www.example.com,proxy`: that name alone
  - `keyword,tracker,block`
  - `list,cn.txt,direct`: every name in a file beside the config, in any of
    the forms such lists are published in

  The most specific rule wins, whatever order the rules are written in.
- **Then a probe.** For a name no rule covers, yamabiko asks a resolver,
  through the tunnel, what a client on a domestic network would be told
  (`names.subnet` is the network the question names). If that address is one
  that goes direct, the name is served domestically: for the next six hours
  its questions go to domestic resolvers outside the tunnel, and its traffic
  stays outside too. Every other name stays in the tunnel and is resolved
  there.
- **A whole site at once.** A probe sorts the name's site too (example.com
  for www.example.com), so the site's other names go the same way without
  each waiting for a probe. One of them whose domestic answer has no address
  that goes direct is probed on its own before the answer goes out; one
  sorted for the tunnel by its site is probed in the background, for next
  time.
- **No made-up answers.** Every address an application is told is one a
  resolver gave. Where an answer's address would otherwise go the other way
  from its name, yamabiko adds a route for that one address before the
  application has the answer.
- **Remembered, encrypted.** What the probes found is kept across restarts
  (`names.remember`, on unless turned off): AES-256-GCM under a key that
  Windows' DPAPI seals for the account yamabiko runs as, or, on Linux, in
  files only root can read. Turned off, what was kept is deleted.

`[names]` holds the resolvers asked and the network a probe asks for. The
panel's Names page shows which way each name went and why, and saves rules
into effect without a restart.

**How often the probe is right.** Tried with the built-in list on 163 names
(domestic sites, sites elsewhere, and sites elsewhere that also have servers
inside), it agreed with a domestic resolver asked directly on 160. The other
three, `baidu.com`, `ctrip.com` and `huawei.com`, answer a probe as they
would a client elsewhere and so stay in the tunnel, as everything did before;
a rule puts them right. No name from elsewhere was sorted as domestic, and
names sorted for the tunnel are never asked of the domestic resolvers.

## Lanes

A lane is a name for a choice of exit. The node in use carries everything
that goes through the tunnel unless a rule says otherwise; a lane lets a rule
say otherwise.

```toml
[lanes]
work  = "Osaka-UDP"
media = "Tokyo-TCP"

[route]
rules = ["suffix,example.org,work", "list,media.txt,media", "cidr,203.0.113.0/24,work"]
```

A rule that ends in a lane's name, where it could say `proxy`, sends what it
rules through the tunnel by the node the lane is set to.

- **Decided at the DNS question.** A name's lane is decided where every other
  rule about names is. The question itself goes by the lane's node, so the
  name resolves as it does from there, and the addresses in the answer are
  then the lane's: a connection to one of them goes by the lane's node. Every
  address an application is told is still one a resolver gave.
- **A session for each node in use.** A lane's node runs beside the node in
  use, with its own loss measurement, error correction and paths. Lanes set
  to the same node share its session, and a session that carries nothing
  sends keepalives and nothing else.
- **Closed, not sent elsewhere.** While a lane's node does not answer, the
  lane is closed: its connections are refused and go by no other node. A
  rule names a lane where the exit matters. A lane set to a node the
  configuration no longer has is closed in the same way, and yamabiko says so
  when it starts.
- **Set while it runs.** `POST /switch?exit=NODE&lane=LANE`, or the choice
  beside the lane on the panel's board, sets a lane to another node. Its new
  connections go there once the node answers, those under way finish where
  they are, and nothing changes if the node does not answer. The choice is
  written to the configuration. A configuration saved through the control
  address or the panel has its lanes take effect with its rules, without a
  restart.
- **One address, two names.** Where a lane's name and a name of no lane are
  answered with the same address, the address stays the lane's: the name of
  no lane works by any exit, the lane's may work by its own only. Between the
  names of two lanes the later answer has the address; `/status` counts how
  often that happened (`lane_conflicts`).
- **What goes by no lane.** A connection whose name yamabiko never saw (an
  application with encrypted DNS of its own, an address typed in) goes by the
  node in use. An address rule can name a lane for those:
  `cidr,203.0.113.0/24,work`.

Lanes need `nodes`, each exit as a `tsubasa://` link, and the adapter: a
configuration with `[lanes]` and `socks-listen`, or without `nodes`, is
refused. Two nodes in use at once should be different servers.

Tried on a real path with two exits. A name of no lane left by the node in
use and a lane's name by the lane's node, three times each, and the questions
about them were asked at the same exits. With the lane's node unreachable its
name failed, and nothing of it reached the other exit. A 6 MB download went
on to its end while its lane was set to the other node, and the next request
on that lane left by the new one.

## Limits

- **The tunnel carries IPv4.** While it is up, yamabiko takes the machine's
  global IPv6 traffic into the adapter and refuses it there, so that
  applications fall back to IPv4 instead of reaching IPv6 destinations outside
  the tunnel; `route.ipv6 = "direct"` lets IPv6 bypass the tunnel instead.
  IPv6 on the local network is not touched. Measured on Windows 11: a TCP
  connection to an IPv6 address is refused after about two seconds, which is
  Windows retrying before it believes the refusal; a UDP application is not
  told and has to time out. On Linux a connection fails in under a millisecond.
- **DNS.** yamabiko gives its adapter resolvers (`dns`; by default `1.1.1.1`
  and `8.8.8.8`) so that names are resolved by resolvers of your choosing,
  through the tunnel, rather than by whichever the local network hands out.
  On Linux this goes through systemd-resolved; where resolved does not manage
  DNS, the system's resolvers stay as they are and yamabiko says so when it
  starts. On Windows the adapter is given the lowest interface metric so that
  its resolvers are asked first, but Windows may still ask another adapter's
  when they do not answer.
- **Routes after a crash.** yamabiko adds some 8800 routes and removes them
  when it exits: on Windows 11 that took a tenth of a second going in and half
  a second for the whole exit. If it is killed, the next start removes what
  the last one left (on Windows, 8797 routes after a forced kill, and the
  table was back to its 37 afterwards; the same on Linux); a reboot clears
  them in any case.
- **Names are read only where the system asks for them in the open**: UDP
  questions on port 53, IPv4. A browser using encrypted DNS of its own, or a
  question sent over TCP, is not read, and its names go the way their
  addresses go. With `dns = []` the system's resolver is left as it is, and
  if that resolver is on the local network its questions never reach the
  adapter at all.
- **The first question for a site no rule names waits for its probe**, about
  one round trip to the server; later ones, for any name of the site, for six
  hours do not. Routes for single addresses were tested on Linux, in network
  namespaces, and on Windows 11 with administrator rights: made, found in the
  system's own table, removed at stop, and removed by the next start after a
  kill.
- **The `direct` group of per-application routing is the least proven part.**
  The code that sends a direct flow out of the physical interface is
  unit-tested and has not been validated against real applications with
  administrator rights. If it cannot start, those flows go through the tunnel
  instead of failing.
- **The proxy can serve the devices at home.** With `socks-listen` on an
  address they reach, it serves the private networks the machine is on and
  nothing beyond them, so a headless box can be the household's proxy.
  `yamabiko -new-key phone` makes a key for a device (256 random bits, given
  as the proxy password) and prints links its proxy app can import; the
  panel's Devices page does the same and shows each link as a QR code to
  scan. A key made or revoked takes effect within seconds, without a
  restart. Once there are keys, every device but the machine itself must
  give one, except those listed in `socks.no-key`. SOCKS5 and HTTP proxies
  send the password unencrypted, so on a network others share a key keeps
  them from using the proxy, not from reading the key.
- **The gateway of a home network** (Linux). With `gateway.enabled`, a device
  that takes the machine as its gateway -- a TV or a console that cannot be
  given a proxy -- is carried as the machine's own traffic is, into the
  tunnel or out directly, and its DNS, sent to whatever server, is sorted
  name by name as the machine's own is (see *How names are sorted*).
- **SOCKS mode resolves names through the tunnel**, by way of
  `apps.smart-dns` (default `1.1.1.1`). On a network where the server cannot
  reach that resolver, names fail while connections to addresses still work;
  point it at one that can be reached.
- **FreeBSD has the adapter and the proxy, not the rest.** Tested in a
  FreeBSD 14.5 virtual machine: the adapter with its split routes, their
  removal at stop and by the run after a kill, the routes for single
  addresses that names are sorted with, and DNS. Routing by application is
  not there (a config that asks for it is refused at start), nor the gateway
  of a home network, nor the panel. The proxy and the sorting of names run
  the code they run on Linux and were not tried end to end there. DNS is set
  through `resolvconf` where it keeps `/etc/resolv.conf`; a file kept by
  hand, as on a host with a static address, is left alone, and names are
  then sorted only for questions asked of a resolver the tunnel carries. A
  yamabiko that is killed leaves its resolvers in `resolv.conf` until it
  runs again or `resolvconf -d yamabiko0` is given.
- **Lanes are tried on Linux.** The run above had the adapter on Linux; on
  Windows the same code has its tests and has not been run against servers.
- **macOS has the adapter and the proxy, not the rest, and the adapter is
  new.** It is a utun, which the system names; the routes are made as on
  FreeBSD, and the resolvers of every network service that is on are set
  with `networksetup` and put back on exit. Run on a Mac in CI, as root:
  the device, its address, a split tunnel's routes, the IPv6 sink and the
  resolvers, made and taken out; and yamabiko end to end against an exit on
  the same machine -- a UDP packet through the adapter and its echo back,
  every route and the interface gone on exit, the routes a killed run left
  taken out by the next. Not run there: TCP through the adapter (with both
  ends on one machine it would loop), and anything by hand. There is no
  gateway and no routing by application. The macOS archives of
  1.0.0-rc.2.5 were added after its tag, from the commit that has the
  adapter; `go install` of that tag builds the proxy mode alone on a Mac.
- **iOS is a preview; Android is not there.** `mobile/vpn` is yamabiko as
  the system's VPN service on iOS: the adapter mode over an adapter the
  system owns. Its core is tested on a desktop and the build compiles the
  application, but it has run on no phone; a release carries it unsigned,
  for the holder of an Apple Developer Program membership to sign.
  `mobile/trial` is the proxy alone inside one application, which the build
  runs in a simulator. See `mobile/vpn/README.md`.

## Build

Go 1.27.3 or later.

```sh
go build ./cmd/yamabiko
```

A release is an archive per system and processor, holding the command built
without cgo, this README, the changelog and the example config, with a
`SHA256SUMS` file over the archives; `deploy/build-release.sh VERSION` makes
them.

`cmd/` also holds three tools that are not part of an installation: `approbe`
and `procdump` show how per-application routing sees the processes on a
machine (read-only, no privileges), and `genchnroute` regenerates the
built-in list of address ranges.

## Relation to tsubasa

yamabiko imports tsubasa's packages; what the two ends speak is tsubasa's
wire protocol, specified in that repository's `PROTOCOL.md`. `yamabiko
-version` prints the version of the build and of the protocol it speaks.

## Community

- A group, for questions and talk: <https://t.me/tsubasahub>
- A channel, for releases and notices: <https://t.me/tsubasafly>

## License

The [PolyForm Noncommercial License 1.0.0](LICENSE)
(`PolyForm-Noncommercial-1.0.0`): a source-available licence, not an
open-source one. In short, and the licence text is what counts: anyone may
use, change and pass on yamabiko for a noncommercial purpose, such as
personal study, research and experiments, or a hobby project, and so may
charities, schools, public research organisations and government
institutions. Any commercial use, including use inside a company or a paid
service built on it, needs a separate licence from the author: ask through
this repository's issues. Copies passed on carry the licence and the
`Required Notice:` line in [NOTICE](NOTICE).

The libraries it is built from keep their own licences (BSD-style for the Go
standard library and golang.org/x, Apache 2.0 for gVisor and google/btree);
each release archive lists them, with their texts, in
`THIRD-PARTY-LICENSES.txt`.

If you send a change, you agree that the author may distribute it under these
terms and under any other terms, commercial licences included.
