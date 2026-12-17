# yamabiko on a phone

What is here is a trial: yamabiko's proxy mode running inside an iOS
application, to see that the Go core runs on a phone and what it costs in
battery and memory. It opens no VPN. The only traffic that goes through the
tunnel is what the trial's own screen fetches.

- `mobile.go` is the Go side: `Start(config)`, `Stop()`, `Running()`,
  `Listening()`, `LastError()`, `Logs()`, `Version()`, in types gomobile can
  bind. It runs the same code the `yamabiko` command runs for a configuration
  with `socks-listen` set.
- `trial/` is a Flutter application with one screen, in English and Chinese: a
  configuration, Start and Stop, a fetch through the proxy with its time and
  rate, the log, and a report to paste into an issue.
- `trial/packages/yamabiko_core/` is the method channel between the two.

Beside the trial, and **written and compiled but not run**: `tunnel.go` and
`vpn/` are yamabiko as the system's VPN service on iOS, so that every
application's traffic goes through the tunnel and goes on in the background.
The Go side is tested here; the application and its extension are compiled
by the continuous build and have run on no phone. See
[vpn/README.md](vpn/README.md).

## Building

Building for iOS needs macOS with Xcode; the Go framework is not kept in the
repository.

    go install golang.org/x/mobile/cmd/gomobile@latest
    go install golang.org/x/mobile/cmd/gobind@latest
    go get golang.org/x/mobile/bind@latest
    gomobile init
    gomobile bind -target=ios -iosversion=15.0 -o Yamabiko.xcframework ./mobile

    mkdir -p mobile/trial/packages/yamabiko_core/ios/yamabiko_core/Frameworks
    cp -R Yamabiko.xcframework mobile/trial/packages/yamabiko_core/ios/yamabiko_core/Frameworks/
    cd mobile/trial
    flutter pub get
    flutter build ios --release --no-codesign

CI does the same on a macOS runner (job `ios`) and keeps the framework and the
unsigned application as artifacts.

## What is checked, and where

Without a Mac, on any machine with Go and Flutter:

    go test ./mobile                      # the calls the application makes, against an exit in the test
    cd mobile/trial && flutter analyze && flutter test

The second runs the screen against a core the tests play: starting and
stopping, a start that is refused, a proxy that ends by itself, coming back
from the background, the report, and the layout on seven screens from a
4-inch phone to a tablet on its side, at two text sizes and in both
languages. `test/shots_test.dart` writes pictures of those, to look at.

On a Mac, CI's `ios` job builds the framework, runs the application on a
simulator against an exit on the same machine (`tool/trialexit`: a tunnel
server that takes streams, with no adapter and no privileges, and a page
behind it), fetches the page through the tunnel, and builds the application
for a phone without signing it. `integration_test/app_test.dart` says how to
run that by hand, on a simulator or a phone.

What none of this shows is the application on a real phone on a real path:
that is what the trial is for.

## Trying it, and saying what happened

The button at the top right copies a report: the versions, what the proxy is
doing, the last fetch, the configuration and the end of the log, with the
password, the keys and every address left out. Paste it into the issue.

iOS stops an application that is not in front and may take its sockets: a
proxy that was running is started again when the application comes back.

## Putting it on a phone

An application runs on an iPhone only when it is signed with a developer
identity that the phone trusts. Two ordinary ways:

- With a Mac: open `mobile/trial/ios/Runner.xcworkspace` in Xcode, choose your
  own team under Signing & Capabilities (a free Apple ID will do; such a build
  runs for seven days), and run it on the phone.
- Without a Mac: membership of the Apple Developer Program, and a CI job that
  signs with that membership's key and sends the build to TestFlight. That job
  is not written yet; it needs the account first.

CI's `ios` job builds the application for every commit, not signed
(`yamabiko-trial-unsigned.ipa`, kept with the run). It is for the holder of
such an identity to sign; unsigned, a phone does not install it. The release
page carried it once and no longer does: the VPN application's package took
its place there (see [vpn/README.md](vpn/README.md)).

## The configuration

yamabiko's own TOML, with these limits in this mode: `socks-listen` must be
set, with a port; the exit goes under `exits` (nodes are not taken); the
password is in the text.

    exits = ["exit=192.0.2.1:15300"]
    password = "..."
    socks-listen = "127.0.0.1:1080"

    [streams]
    tcp = true
