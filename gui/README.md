# yamabiko GUI (Flutter)

A desktop control panel for the tsubasa client. It is a thin UI over
**yamabiko-core**'s local HTTP control API: the Go core owns the TUN and the
routing (it runs elevated) and exposes
`/status`, `/switch`, `/logs`, `/quit` and the rest; this Flutter app just
drives it.

Flutter renders its own pixels (no system WebView), so there's no WebView2 /
WebKitGTK dependency to worry about.

## How it looks

![The service page](docs/service.png)

yamabiko and tsubasa are named for two Shinkansen services, and the panel is
drawn the way a railway draws things for its passengers. The exit in use is a
station sign, with the exits before and after it in the list as the stations
either side; every exit has a mark on the service board -- a ring for running,
a triangle for slow, a cross for no answer; a session with several paths lists
them as tracks, in service, on standby or closed; a chain of relays is a line
map. The colour is a line's, and the palette button offers five more lines and
night service.

The board lists the configuration's lanes under the station sign: for each,
the node it is set to, whether it is in service, closed because that node has
not answered, or still at its last node while the new one is awaited, the loss
its node's session sees, and a choice of the node to set it to. The Names page
offers the lanes beside direct, proxy and block in a rule's choice and says
which lane a name took. The form has the lanes, one `name = node` to a line.

The pictures here are drawn by the tests from made-up data:

```sh
flutter test --dart-define=PREVIEW=out test/board_test.dart --plain-name pictures
```

## Prerequisites

- Flutter SDK (3.x). Desktop toolchain: on Windows, Visual Studio with the
  "Desktop development with C++" workload.
- `flutter doctor` should be green for your target (windows/macos/linux).

## Build & run

The Windows runner is checked in. Build or run it directly:

```sh
cd gui
flutter pub get
flutter run -d windows
```

Point it at a non-default core address with a dart-define:

```sh
flutter run -d windows --dart-define=YAMABIKO_CONTROL=http://127.0.0.1:9301
```

Release build:

```sh
flutter build windows         # output under build/windows/.../Release/
```

## Running the core

Start **yamabiko-core** separately (elevated) with the control endpoint enabled
in its TOML:

```toml
control = "127.0.0.1:9301"
exits   = ["tokyo=landing.example:15300", "osaka=backup.example:15300"]
active  = "tokyo"
```

Then this app shows the live path (RTT / bandwidth / loss / window / per-hop /
FEC recovery) and moves to another exit or node without a restart: the new one
is reached beside the one in use, the sign changes once it answers, and
connections under way finish on the one they began on.

The panel speaks English, Chinese and Japanese: English until another is
chosen with the language button in the bar, beside the one for the line
colour. On Windows and Linux its window has no title bar of the system's:
the bar across the top moves the window and carries its three buttons.

The panel and yamabiko are two programs: yamabiko owns the adapter and the
routes and needs administrator rights for them; the panel only talks to it.
Installed side by side they act as one. Put `yamabiko` (`yamabiko.exe`, with
`wintun.dll`, on Windows) and `yamabiko.toml` in the folder the panel's
executable is in -- or name them with `YAMABIKO_CORE` and `YAMABIKO_CONFIG`
-- and when yamabiko is not running the panel offers **Start service**. It
starts yamabiko directly when the configuration only listens as a proxy
(`socks-listen`), and through the system's prompt for administrator rights
(UAC on Windows, `pkexec` on Linux) when it creates an adapter.

Closing the panel leaves the tunnel up. To stop yamabiko, or to start it
again, open the menu on the **In service** pill at the top right; yamabiko
puts the routes and DNS back as it does on an interrupt. It reads its
settings when it starts, so after a save the panel shows a strip offering the
restart. With nothing beside the panel to start, the menu offers only the
stop.

The **Log** page shows what yamabiko has logged since it started, a thousand
lines back at most, and follows it. The chart on the service page is the
last two minutes of the application's traffic through the tunnel.

![The log page](docs/log.png)

The **Names** page shows which way each name has been going and why (a rule,
or a probe that found it served domestically or from elsewhere), says which way a
name would go before anything asks for it, and edits the rules about names,
which take effect when saved.

![The names page](docs/names.png)

The **Devices** page is for a yamabiko that serves other machines on the
network as their proxy (`socks-listen`). It makes a key for each device,
shows the server, port, user name and key to type into the device's proxy
settings, or the same as a QR code to scan, and revokes a key. Both take
effect within seconds, without a restart.

![The devices page](docs/devices.png)

## Verification

Build the panel for a release from clean (`flutter clean`, then `flutter
build windows --release`). A release build keeps of the icon font only the
icons the code uses, and Flutter has left an older build's font in place:
the panel then shows blanks for the icons added since. `go run
./gui/tool/checkicons <Release folder>`, from the repository's root, checks a
built panel for that, and `deploy/build-release.sh` runs it before it packs
one.

Run `flutter analyze` and `flutter test` before a release. The tests cover the
control API client, configuration editor loading/synchronization, and the
service page: what the sign and the boards show for a given status, and what
their taps do. Starting yamabiko from the panel is tested as far as a test
can go without the rights prompt: finding it, deciding whether it needs
rights, the exact command, and -- with `--dart-define=CORE_SMOKE=<folder>` --
a real proxy-mode yamabiko started, its log read, stopped through the control
address, and started again. The prompt itself has to be tried by hand. The
API contract is defined by `internal/yamabiko/control.go`.

Only the Windows runner is provided and build-verified. macOS/Linux desktop
packaging and tray integration require their own platform validation.
