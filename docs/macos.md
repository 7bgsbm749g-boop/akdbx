# macOS broker (0.43.0)

The macOS broker runs locally as your normal user with Python 3.11 or newer.
It uses the shared encrypted KeePass vault, metadata search, private HTTPS
pages, password writes, paired extension protocol and non-secret receipts.
The native host supports Chrome, Edge, Helium and Firefox 153+. From 0.49.0,
use `--browser chromium` for Chromium or `--browser brave` for Brave. Brave
reads Chrome’s host folder, so both use one launcher and registration.

The [support matrix](support-matrix.md) lists each operation on macOS next to
Linux and Windows, with the CI job that proves it.

Safari requires a containing app, a Safari native-messaging adapter and
signatures for the app and extension. Direct macOS distribution also requires
Developer ID signing and notarization. See Apple’s [packaging guide](https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari)
and [distribution guide](https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension).

## Install and run

Install the same release wheel as Linux and Windows. The platform dependency
markers select the PyObjC ApplicationServices bridge on macOS. This single
framework package supplies managed Accessibility and Core Foundation references. Use a virtual environment:

On Intel Macs (x86-64), pip builds the cryptography dependency from source.
This also applies to the first run of the npm launcher. Install the Xcode
Command Line Tools (`xcode-select --install`), Rust and OpenSSL 3 before
installing akdbx. With Homebrew, run `brew install rust openssl@3`.
[Upstream build instructions](https://cryptography.io/en/latest/installation/#building-cryptography-on-macos).

```sh
python3 -m venv .venv
.venv/bin/python -m pip install /path/to/akdbx-VERSION-py3-none-any.whl
```

Use an existing local KDBX file in a directory owned by your user, without
symlink components or writable ancestors owned by other users. Vaults and
private keys must be regular private files (mode 0600); the vault must have
one hard link. Extended allow ACLs on private files or their trusted path components are refused, including inherited grants; deny-only ACLs are accepted. Keep other editors and sync writers away during saves, as on
Linux. The broker never changes permissions on an existing vault for you.
Do not use a path through `/tmp` or `/var`, which are symlinks on macOS; use
the actual home directory or the physical path returned by `pwd -P`.

Configure a browser-trusted HTTPS certificate for `localhost` and its private
key as [Private HTTPS pages](private-pages.md) describes. Installing a local
certificate authority is a separate setup decision. Then start the broker:

```sh
.venv/bin/akdbx --unlock-origin https://localhost:9443 serve /absolute/path/to/vault.kdbx \
  --tls-cert /absolute/path/to/localhost.pem --tls-key /absolute/path/to/localhost-key.pem \
  --default-fill-route extension
```

The first launch creates and verifies missing default runtime parents with mode 0700. The default socket is `~/Library/Application Support/akdbx/run/s`, with mode
0600 in an owned mode-0700 runtime directory. `akdbx status` discovers that
same socket without XDG environment variables. An explicit global `--socket`
selects another private endpoint; macOS socket paths must be shorter than
104 bytes. Each accepted RPC is checked before reading a request. Every client connection checks the actual peer's effective user through
Darwin `getpeereid` and its kernel-reported PID. Socket path resolution uses
`F_GETPATH` on the validated directory descriptor and checks its ancestry and
identity again. Same-user compromise remains outside the broker's boundary.

Open the private unlock link and enter the master password there. It never
passes through the CLI, shell or agent. Chrome or Edge can use the existing
extension route:

```sh
.venv/bin/akdbx extension install --browser chrome
.venv/bin/akdbx extension build --output /absolute/path/to/extension
```

Load the built extension (the same generic build as the release's Chrome
ZIP), confirm the broker address that its popup shows on first use
(`https://localhost:9443` here; `akdbx status` shows it as
`extension_trust.origin`) and pair it as
[Extension route](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/extension.md) describes. Chrome's host manifest is under
`~/Library/Application Support/Google/Chrome/NativeMessagingHosts`; Edge's is
under `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts`.
Pairing and sealed values use the same protocol as Linux and Windows.

Firefox 153+ is supported from 0.47.0 with its own native host and extension
build. See [Firefox setup](firefox.md); its macOS host manifest goes under
`~/Library/Application Support/Mozilla/NativeMessagingHosts`.

For user-started authenticator QR import, use the separate 1.1.0+ importer.
The default capture socket is `~/Library/Application Support/akdbx/run/u`.
From 0.49.0 the importer also accepts `--browser chromium|brave` and uses the
fill extension host's folders. Brave reads Chrome's folder, so Chrome's importer
registration already serves Brave.
See [private import](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/private-import.md) for browser builds and registration.

## Guided setup and login

From 0.49.0, run `akdbx setup` in your macOS login session. For example:

```sh
akdbx setup --yes --vault /absolute/path/to/vault.kdbx \
  --tls-cert /absolute/path/to/localhost.pem --tls-key /absolute/path/to/localhost-key.pem \
  --browser chrome --start-at-login
```

Setup configures the extension route only: it refuses `--cdp-profile` on
macOS. To add CDP, see [Chromium CDP](#chromium-cdp).

Use `--dry-run --json` to check the plan. The login stage installs
`~/Library/LaunchAgents/org.akdbx.broker.plist`. It uses the selected Python and
vault, starts locked, and suppresses the unlock link in service output. Setup
checks the selected RPC socket before starting a broker. If the vault already has a
broker, use its socket and origin. The LaunchAgent preserves `AKDBX_LOCK_TIMEOUT`
as an explicit timeout in seconds. Changes to a loaded job apply at next login.
Use `akdbx status` to get the private link and check that
`lock_event_sources.macos` is `listening`. The broker listens for screen lock,
sleep and wake in the GUI login session. Losing a listening helper locks the vault.

## Private pages and phone codes

- For the relay, select `--access relay` in setup. Check `relay.connected` in
  broker status. TLS terminates at the broker. CI exercises a local test relay.
- For Tailscale Serve, setup prints the verified HTTPS loopback mapping. The
  broker also accepts a Serve backend on its private Unix socket. With the
  default RPC path the backend is `~/Library/Application Support/akdbx/run/u`.
  Use the root-run open-source Tailscale daemon for a filesystem socket. See
  [private pages](private-pages.md#tailscale-serve-unix-socket-linux-and-macos).
- One-shot unlock webhooks use `unlock_notifications_protocol: 1`. SMS ingest
  uses `sms_protocol: 1`; the phone or SMS provider needs access to the
  configured HTTPS origin. See [SMS sources](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/sms.md).
- SMS codes fill web pages through the paired extension (fill extension
  0.13.0+, `extension_code_protocol: 1`): `pin-code-target --route extension`,
  then `fill-sms-code`. Without a CDP profile, status reports
  `sms_fill_routes: ["extension", "native"]` and
  `code_browser_configured: false`. The extension applies the CDP code pin's
  field, focus, origin, single-use and expiry checks, and the code never
  reaches the agent. CI proves this route on macOS in Firefox.
- For a Chromium QR capture host, select `--capture-host --capture-browser
  chrome|edge|helium|chromium|brave` and supply `--capture-extension-id ID` after
  loading the capture extension. Setup runs the importer's `install-host
  --browser BROWSER` with the default capture socket. The importer uses that
  browser's `NativeMessagingHosts` folder and creates it when it is missing;
  Brave uses Chrome's folder. For Firefox, run `install-host --browser firefox`
  yourself. The host requires `totp_import_protocol: 1`. A
  capture still needs confirmation on the private page before a save.

## Chromium CDP

Versions from 0.50.1 support CDP on macOS. The extension remains the default,
and guided setup does not configure CDP: start the broker with the options
below yourself. Before enabling CDP, verify that only trusted
clients can reach the browser’s loopback TCP listener. For example, run Chrome
and the broker inside a dedicated VM that only you can access, with no port
forwarding. On a shared Mac, keep using the extension unless you have verified
equivalent isolation. Any local process that can reach the debugger can read
filled fields. A private profile and the broker’s socket UID check do not
restrict incoming connections to Chrome.

Once client isolation is in place, start Chromium with a dedicated
mode-0700 user-data directory and `--remote-debugging-port=0` under `umask 077`.
Give the broker that physical path with `--password-browser-profile` for
credentials and read pins and `--card-browser-profile` for cards. Identities
and SMS codes use the password profile when set, otherwise the card profile. Use `--browser-profile-root` to select a named slot at pin time.
Select `--route cdp` or configure `serve --default-fill-route cdp`. Check
`fill_routes` and the relevant `*_browser_configured` fields in `status`.

Before sending a WebSocket handshake, the broker checks the exact reciprocal
established IPv4 loopback connection in Darwin's kernel TCP table. The socket
owner must match the broker UID. The broker checks the profile ancestry,
directory and port file for extended allow ACLs. An unverifiable peer or path
refuses delivery. See [browser pins](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/target-fill.md).

## Android devices (after 0.50.1)

A macOS broker drives an attached Android device or emulator with the same
checks as Linux. You run the device and its adb server; akdbx never starts or
stops them. Register it with:

```sh
akdbx android setup --attach SERIAL --adb-port 5037
```

`--adb` defaults to `adb` on `PATH`, then `platform-tools/adb` in `--sdk`,
`ANDROID_HOME`, `ANDROID_SDK_ROOT` or `~/Library/Android/sdk`. Setup stores
that path as given, without following links, so Homebrew's
`/opt/homebrew/bin/adb` keeps working after an upgrade. Setup checks
that the device is online on that server and turns off spoken passwords. It
writes `~/.config/akdbx/android-devices.json` (or `AKDBX_ANDROID_DEVICES`) as a
mode-0600 file in a folder that only you can write. On macOS that file must
have one hard link, and neither the file nor its folder may have an allow ACL
entry; deny-only entries are accepted. The broker reads the file at each
request, so it needs no restart.

Before it sends a byte to the adb server, or a WebSocket handshake to Chrome's
forwarded DevTools port, the broker finds that exact loopback connection in
Darwin's kernel TCP table and requires your UID as the owner of the server
side. The same Chrome typed check, site rules and single-use pins apply as on
Linux. See [Android devices](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/android.md).

adb's loopback server accepts a client from any local account, and adb gives
that client full control of the device. akdbx checks the server's owner, not
its other clients. On a Mac with other user accounts, protect the adb port as
you would a browser debugging port.

The managed emulator (`android setup --create` or `--manage-avd`, `android
wake`) needs Linux with systemd and KVM. On macOS these commands refuse, and
`akdbx status` reports `android_managed_emulators: false`. To use an
emulator, start it yourself (for example from Android Studio) and attach it.

## Broker in its own account (0.87.0)

A program that runs as your user can stop a broker of your user, change the
files that start it, and start a fake broker that shows a fake unlock page. To
stop this, run the broker in its own hidden account, as on Linux (see
[Broker in its own account](security.md#broker-in-its-own-account-linux-0730)).
Programs of your user then cannot read its memory or its files, change its
code or settings, or take its socket. `akdbx isolate` does not set this up on
macOS yet; an administrator does these steps. It needs macOS 13 or newer: the
CLI opens the broker's socket folder for search only, which macOS 13 added (on
an older Mac the CLI refuses the trust file with that reason). The examples are
for the desktop user `alice` (UID 501) and the broker account `_akdbx-alice`
(UID 451).

1. Make the hidden broker account and its group (choose a UID and GID below
   500 that `dscl . -list /Users UniqueID` and `dscl . -list /Groups
   PrimaryGroupID` do not show):

   ```sh
   sudo dscl . -create /Groups/_akdbx-alice PrimaryGroupID 451
   sudo dscl . -create /Users/_akdbx-alice UniqueID 451
   sudo dscl . -create /Users/_akdbx-alice PrimaryGroupID 451
   sudo dscl . -create /Users/_akdbx-alice UserShell /usr/bin/false
   sudo dscl . -create /Users/_akdbx-alice NFSHomeDirectory /private/var/akdbx/alice/home
   sudo dscl . -create /Users/_akdbx-alice IsHidden 1
   ```

2. Make its folders below root-owned folders, and give it a copy of the vault.
   The broker uses only that copy, so do not edit your old file:

   ```sh
   sudo install -d -o root -g wheel -m 0755 /private/var/akdbx /private/var/akdbx/alice
   sudo install -d -o _akdbx-alice -g _akdbx-alice -m 0700 /private/var/akdbx/alice/home /private/var/akdbx/alice/run
   sudo install -o _akdbx-alice -g _akdbx-alice -m 0600 ~/vault.kdbx /private/var/akdbx/alice/home/vault.kdbx
   ```

   The vault cannot stay in your folder yet: on macOS the broker refuses a
   vault folder that gives another account access through an ACL.

3. Install akdbx for the broker account in a folder that only root can change,
   with a Python 3.11 or newer that only root can change. Each file and folder
   of that Python must belong to root and must not be writable by a group or
   other users. The python.org installer lets the `admin` group change its
   framework, and Homebrew's Python belongs to your user: use neither as it is.

   Download the release wheel and `SHA256SUMS` from the akdbx GitHub release,
   check the wheel, and install it. Each command runs only if the one before it
   succeeded, so a wheel that fails the check is not installed:

   ```sh
   grep ' akdbx-0.87.0-py3-none-any.whl$' SHA256SUMS | shasum -a 256 -c &&
     sudo /path/to/root-owned/python3 -m venv /opt/akdbx/alice/venv &&
     sudo /opt/akdbx/alice/venv/bin/python -m pip install ./akdbx-0.87.0-py3-none-any.whl
   ```

4. Write the LaunchDaemon `/Library/LaunchDaemons/org.akdbx.alice.plist`
   (owner root, mode `0644`). It runs the broker as the broker account, for
   your UID:

   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0"><dict>
     <key>Label</key><string>org.akdbx.alice</string>
     <key>UserName</key><string>_akdbx-alice</string>
     <key>EnvironmentVariables</key><dict><key>HOME</key><string>/private/var/akdbx/alice/home</string></dict>
     <key>ProgramArguments</key><array>
       <string>/opt/akdbx/alice/venv/bin/akdbx</string>
       <string>--socket</string><string>/private/var/akdbx/alice/run/s</string>
       <string>--unlock-origin</string><string>https://NAME.TAILNET.ts.net:8443</string>
       <string>serve</string><string>/private/var/akdbx/alice/home/vault.kdbx</string>
       <string>--client-uid</string><string>501</string><string>--no-print-unlock-link</string>
     </array>
     <key>RunAtLoad</key><true/>
     <key>KeepAlive</key><true/>
   </dict></plist>
   ```

   Stop your own broker first, and keep it from starting at your next login
   (for the LaunchAgent of `akdbx setup`: `launchctl bootout
   gui/$(id -u)/org.akdbx.broker` and `launchctl disable
   gui/$(id -u)/org.akdbx.broker`), then run
   `sudo launchctl bootstrap system /Library/LaunchDaemons/org.akdbx.alice.plist`.
   With `--client-uid`, the socket folder gets mode `0711` and the sockets mode
   `0666`. Each socket reads no byte from a peer other than you and the broker
   account; the private page socket (`u`) also accepts root, which tailscaled
   uses.

5. Write the trust file for your UID, as root, mode `0644`. `/etc` is a
   symbolic link on macOS, so its path is `/private/etc/akdbx/client-501.json`:

   ```sh
   sudo install -d -o root -g wheel -m 0755 /private/etc/akdbx
   printf '%s\n' '{"version": 1, "broker_uid": 451, "socket": "/private/var/akdbx/alice/run/s", "unlock_origin": "https://NAME.TAILNET.ts.net:8443"}' | sudo tee /private/etc/akdbx/client-501.json
   ```

   The file and each folder above it must belong to root, be writable by root
   only, and have no ACL entry that allows access. Your CLI, the browser
   extension host and the QR capture host then use that socket, require that
   broker UID on each connection, and trust that unlock origin, as on Linux.

6. Open the private page through Tailscale Serve to the broker's page socket
   (`sudo tailscale serve --bg --https=8443 unix:/private/var/akdbx/alice/run/u`
   with the open-source `tailscaled`, which runs as root). The akdbx relay for
   such a broker comes with `akdbx isolate` on macOS. Do not use the local
   HTTPS page: when the broker is stopped, a program of your user can serve a
   fake page on its loopback port.

7. Run the lock watch in your login session. The broker runs outside your
   session, so it cannot hear its screen lock, sleep and wake notifications.
   `akdbx lock-watch` listens for them as you and holds one connection to the
   broker. The broker locks at each event, and also when the watch stops or
   your session ends. It attaches only after the session notifications are
   ready. Run it as a LaunchAgent of your user, with the absolute path of your
   `akdbx` (launchd does not search your virtual environment), in
   `~/Library/LaunchAgents/org.akdbx.lock-watch.plist`:

   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0"><dict>
     <key>Label</key><string>org.akdbx.lock-watch</string>
     <key>ProgramArguments</key><array>
       <string>/Users/alice/.venv/bin/akdbx</string><string>lock-watch</string>
     </array>
     <key>RunAtLoad</key><true/>
     <key>KeepAlive</key><true/>
   </dict></plist>
   ```

   Then run `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.akdbx.lock-watch.plist`.
   `akdbx status` shows `lock_event_sources.macos`: `listening` while a watch
   is attached, else `unavailable`. A program of your user can stop the watch
   (the broker then locks), or hold a fake one that never reports a lock (the
   broker then locks only after its idle time).

A macOS broker in its own account fills web pages over the paired extension
route, its default route. It refuses CDP pins (`akdbx status` shows
`broker_own_account: true` and no `cdp_handoff_protocol`), native field pins and
Android devices over adb, with a clear message before any vault access. Two
requests have no extension route, so they are not available with it yet:
`capture-page-shape`, and a read pin in a child frame (pin a read in the top
document instead). The
SSH agent works with `serve --ssh-agent`; its socket accepts you and the broker
account only.

## Limits

- Native field protocol 1 (0.50.1+) supports retained Accessibility text
  controls in the frontmost native app. In System Settings → Privacy & Security →
  Accessibility, grant access to the process macOS identifies for the broker.
  Check `native_field_accessibility_granted: true` in `akdbx status`. The broker
  checks permission without prompting. It can operate only on fields that
  pass the [native field checks](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/native-fields.md).
- From 0.52.0, password, combined login and generated-password pins fill a
  stock AppKit secure field (`NSSecureTextField`). This field reports no
  character count. Its Accessibility value has one mask character for each
  UTF-16 unit of the text, so the broker compares that length with the written
  password. A stock field never gives the password back. If the field holds a
  different length after the write (for example, the app cuts the text at a
  maximum length), the result is uncertain, never success. A secure field that
  already shows text instead of mask characters is refused before the write.
  If an empty field shows text only after the write, the result is uncertain.
  Status lists `password` and `login` in `native_field_modes`.
- Numeric window pins remain unavailable. `CGEventPostToPid` directs input to a
  process and cannot bind a keyboard event to a field. Secure Event Input also
  restricts synthesized keyboard input. Status reports
  `target_fill_delivery: "unavailable"` and an empty `target_fill_modes` list.
- From 0.46.0, `merge`, `admit` and `merge-status` use the built-in
  engine and the same encrypted snapshot and recovery protocol as Linux.
- Screen lock and the LaunchAgent need the user's GUI login session. There is
  no sleep-delay inhibitor. CI tests delivery of the lock notification in that
  session; a physical sleep/wake cycle and a live tailnet are outside this test.
- Safari needs a signed Apple browser wrapper. The fill extension and the
  separate QR capture extension use Chromium or Firefox native messaging, so
  neither runs in Safari.
- SMS ingest is available. SMS codes fill web pages through the paired extension,
  or through a CDP code pin once a browser profile is configured (`sms_fill_routes`
  then lists `cdp`). From 0.50.1 they also fill native app fields with
  `pin-native-target --mode code`, so status lists `native` too. A window pin has no SMS route on macOS.
- Android: attached devices only. The managed emulator requires a Linux host
  with systemd and KVM. CI has no Android device or emulator on macOS:
  GitHub's arm64 macOS runners have no nested virtualization, so the emulator
  cannot start there. The macOS proof covers the host side (see Validation).
- The Linux privileged secret-sink helper requires Linux peer credentials and
  systemd; same-user file sinks use the shared POSIX code, with no macOS CI.
- iOS and iPadOS cannot run this Python broker. This is macOS support only.

## Validation

The `Native macOS broker` CI job uses a real Darwin runner for Unix peer
credentials, private socket RPC, encrypted save/reopen, checked TLS loading
and unlock, the extension protocol tests, and native field tests against a
separate AppKit application. The native field tests require the runner’s existing
Accessibility grant and fail if it is missing. It also installs and removes the
native host for each supported browser, runs guided setup with the
LaunchAgent, the capture host and lock notifications in the runner's GUI
session, and runs peer checks and DOM fills in Chrome, including cards on the
page and in Adyen, Computop and Stripe frames, and key-file and hardware-key
unlock on the private page. It runs the Android
route suite with a fake device. A real loopback adb server stand-in and a
DevTools forward owned by the runner user pass the kernel owner check.
`android setup --attach` runs the real check and a stand-in adb, then writes
the private device file. A stand-in owned by `_www` receives zero bytes from
setup, probes, helper runs and the DevTools handshake. The `firefox-extension-browser` job runs
the real Firefox extension on macOS 15. The `macos-extension-browser` job loads
the built Chromium extension in Chrome for Testing 153 on macOS 15 and runs the
extension suite, TOTP, and QR capture on the CDP and extension routes, with no
skips (Google Chrome 137 and later ignore `--load-extension`). The broker job installs the same wheel in the release workflow. Linux simulations are not evidence of native macOS
behavior. Safari application signing, installation and live browser behavior
belong to the separate Safari extension delivery.
