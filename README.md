# PuirkleFTP

A simple, friendly file transfer client and server for Windows, written in Rust.

- **PuirkleFTP** is the client. It speaks **FTP, FTPS and SFTP**. Your computer is on the
  left, the server is on the right, and transfers are at the bottom, like FileZilla but less cluttered.
- **PuirkleFTP Server** is an **FTP / FTPS / SFTP server** with a small window for users, folders
  and permissions, plus a web page for downloads, share links and remote administration.

Both programs update themselves from this repository's releases.

## Download

From the [latest release](https://github.com/Puirkle/PuirkleFTP/releases/latest):

- **`PuirkleFTP-Setup.exe`** (recommended): a normal Windows installer. It lets you pick the
  client, the server or both, and install just for you (no admin) or for all users (Program Files).
  It adds Start menu entries (so Windows Search finds them), optional desktop shortcuts and an
  uninstaller in *Settings → Apps*. Uninstalling keeps your sites and server settings.
- **`PuirkleFTP.exe`** and **`PuirkleFTP-Server.exe`** (portable): single files with no installer.
  Put one in a folder where it will stay (for example `C:\PuirkleFTP`) and double-click it. The first
  time it starts, it adds itself to the Start menu. You can turn this off under *Help* (client) or
  *Settings* (server).

Windows SmartScreen may warn about a new download: click *More info → Run anyway*.

Both programs also run on Windows Server and on virtual machines without a graphics card: they
draw with Direct3D, which Windows can do in software, and fall back to OpenGL. If the window
still cannot open, a message says why. To force one renderer, set `PUIRKLE_RENDERER` to
`wgpu` or `glow`.

## The client

- **Quick connect bar**: host, user, password, port and protocol. You can paste addresses such as
  `ftp://user@host:2121/folder` or `sftp://user@host/home/user`.
- **Protocols**:
  - **Auto detect** (the default): SFTP when the server speaks SSH; otherwise FTPS, and plain FTP
    only when the server has no FTPS. A self-signed certificate is accepted with a warning in the
    log (pick *FTPS (TLS)* to refuse it). If port 21 is closed, SFTP on port 22 is tried. The
    result is remembered for the session, so transfers don't detect again.
  - FTP
  - FTPS (explicit TLS), with an option to accept self-signed certificates
  - SFTP, with a password or a key file (Ed25519, ECDSA and RSA keys all work). The first time you
    connect to a server, PuirkleFTP remembers its host key. If the key ever changes, it warns you.
- **Like FileZilla**:
  - Menu bar, message log, and folder trees on both sides
  - Transfer queue with **Queued / Failed / Successful** tabs, progress, speed, time left and **Retry**
  - **When a file already exists**: ask, overwrite, overwrite if the size differs, **resume**, or skip,
    with "always do this"
  - **View / Edit**: opens a server file in its usual program. When you save it, PuirkleFTP offers
    to upload it back.
  - **Site Manager** for saved servers, with **Import from FileZilla…** (reads FileZilla's
    `sitemanager.xml`, including saved passwords that are not protected by a FileZilla master password)
- **Easy transfers**:
  - Double-click a file, or drag files between the two sides
  - Drop files from Explorer onto the window
  - Use the Upload / Download buttons or the right-click menu
  - Folders are copied with everything inside them
- **Quick connect history**: the ▼ button next to *Connect* lists the last 10 servers you connected
  to, like FileZilla's Quickconnect menu (passwords encrypted like saved sites). *Clear history* empties it.
- **Several servers at once**: each server gets its own tab (`Ctrl+T` for a new tab, `Ctrl+W` to close one).
- **Fast transfers**: several files are copied at the same time (2 by default, up to 10 per tab), even
  inside one big folder. Transfers use their own connections, so you can keep browsing meanwhile.
- **Speed limits** for downloads and uploads, under *File → Options*.
- **File dates are kept**: copied files keep their original "modified" date. Uploads need SFTP or an
  FTP server that supports `MFMT`.
- **Queue survives restarts**: transfers that had not finished when you closed PuirkleFTP show up
  under *Failed transfers*. Click **Retry all** and they reconnect to the right server.
- **Compare folders** (*View* menu) colours files that are only on one side (yellow), have a
  different size (red), or are newer (green).
- **Synchronized browsing** (*View* menu): opening a folder on one side opens the same folder on the
  other side.
- **Search the server** (🔍 button): finds files by name in every folder below the current one. You can
  use `*` and `?`. Results can be opened or downloaded.
- **File permissions** (right-click → *File permissions…*): chmod with checkboxes or a number such as
  `755`. It can also apply to everything inside folders.
- **Proxy**: SOCKS5 or HTTP CONNECT, for every protocol (*File → Options*).
- **Active or passive FTP**: set per site in the Site Manager. Passive is the default.
- **Keep-alive**: idle connections are kept open, and are reopened quietly if the server closed them.
- New folder, rename and delete on both sides. Files deleted on your computer go to the Recycle Bin.
- **Folder sync** (*File → Folder sync…*): keep a folder on your computer and a folder on a saved
  server the same, in either direction. Only new and changed files are copied. Optionally, files
  removed from the source are deleted on the other side (downloaded files go to the Recycle Bin).
  Run a job by hand, every N minutes while PuirkleFTP is open, or from **Windows Task Scheduler**
  so it also runs when PuirkleFTP is closed (results go to `%APPDATA%\PuirkleFTP\sync.log`).
- **Light or dark theme, English or Thai** (*File → Options → Appearance*). Both programs.
- **Keyboard**: `Enter` opens, `Backspace` goes up, `F5` refreshes, `F2` renames, `Del` deletes, `Ctrl+A` selects all.

Saved sites live in `%APPDATA%\PuirkleFTP\sites.json`, options in `settings.json`, and unfinished
transfers in `queue.json`, sync jobs in `sync_jobs.json`. Passwords are saved only if you tick
*Remember password*, and then they are **encrypted** with Windows DPAPI, so only your Windows account
on this PC can read them. The proxy password too. Passwords saved as plain text by older versions
are encrypted the first time this version starts.

## The server

1. Open **PuirkleFTP Server** and go to **Users**. Add a user with a password and one or more
   **folders**. Each folder is shown to the user under a name such as `/` or `/photos`, with its own
   permissions (download, upload, delete). Users can never leave their folders.
2. Click **▶ Start server**. The dashboard shows the address to connect to, who is connected, what
   they are transferring, and a **Kick** button.
3. **Groups** let several users share the same folders, speed limits and disk quota. A user's own
   folder wins if both use the same name.
   - **Disk quota** (per user, or per member of a group): the most a user may store in the folders
     they can upload to. An upload that would go over it is stopped and the partial file removed.
     The user's form shows how much they use now.
4. **History** lists every upload, download, delete and refused upload: time, user, address, file
   and size. Filter it, or **Export CSV…** for Excel. It is kept in `history.jsonl` in the settings
   folder (turn it off under Settings).
5. **Two-factor login** (per user, under Users): click *Turn on…*, scan the QR code with an
   authenticator app (Google Authenticator, Microsoft Authenticator, 2FAS…) and save the user. From
   then on the user also needs the 6-digit code from the app:
   - FTP / FTPS: type the code right after the password, e.g. password `s3cret` and code `123456`
     → type `s3cret123456` as the password.
   - SFTP: the client asks for the code after the password (or use the same password+code form).
   - Web page: there is a box for the code.
6. **Share links**: pick a file on the server PC and get a link anyone can open in a browser to
   download it. A link can end after some days, after a number of downloads, and can need a
   password. The link is copied to the clipboard; the tab lists all links (including those users
   made on the web page) with *Copy link* and delete. Links need the web page to be on.
7. Under **Settings** you can change:
   - the port (default 21), and whether only this PC or the whole network can connect
   - encryption: plain FTP, FTP and FTPS, or FTPS only. A self-signed certificate is made
     automatically; in PuirkleFTP, pick *FTPS (allow self-signed)*.
   - **Let's Encrypt**: a free certificate that every FTP program trusts. Enter the server's domain
     name (for example `ftp.example.com`), optionally an e-mail address, tick that you agree to the
     Let's Encrypt Subscriber Agreement and save. The running server (or the Windows service) then gets
     the certificate within seconds and renews it by itself when a third of its lifetime is left; the
     new one is used without a restart. Let's Encrypt checks the domain over HTTP, so the domain must
     point to this server and **port 80** must reach this PC while a certificate is fetched (forward
     it on the router; Windows Firewall is handled by the program's own rule). Clients then connect
     with plain *FTPS* to the domain name. The certificate is kept in `letsencrypt-cert.pem` /
     `letsencrypt-key.pem` in the settings folder.

     If **port 80 is already used** by nginx, IIS or another web server, the log names that program,
     and you choose how the check reaches PuirkleFTP Server:
     - **This program answers it on another port** (for example 8089), and nginx passes the check
       on. Without nginx, forward the router's outside port 80 to that port instead.
     - **nginx serves it from a folder**: leave the folder empty. The program writes the check
       file into its own folder (`%ProgramData%\PuirkleFTP\letsencrypt-www`), and the include line
       already points nginx there, so pasting that line is the only nginx setup. Pick a folder only
       if your web server must serve its own; the file is removed afterwards either way.

     For nginx, paste **one** of the two lines the window shows (each has a Copy button) into
     `nginx.conf`, once, and reload nginx:

     - nginx has **no** `server` block for the FTP domain yet (the usual case when nginx runs
       other sites): put this inside `http { }`, next to the other `server` blocks. The file holds
       a complete `server` block for port 80 that answers only the FTP domain names.

       ```nginx
       include "C:/ProgramData/PuirkleFTP/nginx-letsencrypt-site.conf";
       ```

     - nginx **already** has a `server` block for the domain on port 80: put this inside it.
       Putting it anywhere else gives *"location" directive is not allowed here*.

       ```nginx
       include "C:/ProgramData/PuirkleFTP/nginx-letsencrypt.conf";
       ```

     PuirkleFTP Server writes both files and keeps them matching the settings (domain names, the
     port to pass the check to, or the folder to serve it from). After changing those settings,
     save and reload nginx.
   - **Allowed domain names**: only people who connect using one of these names get in, for
     example `ftp.resincore.tech` but not `resincore.tech`, even though both point to the same
     PC. `*.files.example.com` allows every name under `files.example.com`. The Let's Encrypt
     domain is always allowed. The name is checked where the client sends it: FTPS (the TLS
     server name), the web page (the address in the browser) and FTP programs that send the
     `HOST` command; a wrong name is refused and logged. Plain FTP from most programs, a
     connection by IP address, and SFTP don't send a name; they get in unless you also tick
     *refuse connections that give no name*, which also turns SFTP off. The nginx site file
     answers only these names, so nginx keeps serving your other sites as before.
   - **speed limits** for the whole server (users and groups can have their own too)
   - **IP blocking**: addresses or ranges (such as `192.168.1.0/24`) to block, or to allow only.
     After 5 wrong passwords within 10 minutes, an address is banned for 60 minutes; the numbers
     can be changed. Banned addresses are listed on the dashboard with an **Unban** button.
   - **upload rules**: file names that may never be uploaded (such as `*.exe; *.bat`), or the only
     ones that may (such as `*.jpg; *.pdf`), and the largest file allowed. Renaming a file into a
     blocked name is refused too.
   - passive ports, public IP, connection limit, welcome message, and start on launch
   - **SFTP**: also serve the same users and folders over SFTP (SSH), on port 2222 by default.
     The server's key is made the first time and kept in `sftp-host-key`; its fingerprint is shown
     so users can check it when their program asks the first time.
   - **Web page** (port 8080 by default, HTTPS with the server's certificate when FTPS is on):
     - users sign in to browse and download their files and make share links for them
       (turn this off to keep the page for share links only)
     - with a **web page administrator** password set, you can sign in as administrator to see who
       is connected, kick them, unban addresses, turn accounts on or off, reset a user's password or
       two-factor login, see the history, and see or delete every share link. The administrator can
       have two-factor login too.
     - *Public address* is the start of share links, for example `https://ftp.example.com:8080`.
       Left empty, links use the public IP or this PC's network address.
     - wrong passwords on the web page count towards the same ban as FTP.
   - **Notifications** to a Discord webhook, a Telegram bot, or any webhook that takes JSON
     `{"text": "…"}`: when an address is banned, an upload is refused, something goes wrong (such as
     a certificate that cannot be renewed), and optionally on every login or upload. *Send a test*
     checks the setup. (LINE Notify was shut down by LINE in 2025, so it is not offered.)
   - **Window password**: the server window asks for it when it opens, so other people using the
     PC cannot change users or settings. The server keeps running while the window is locked.
     If you forget it, run `PuirkleFTP-Server.exe --reset-window-password` as an administrator.
   - **Windows Firewall**: when the server or the service starts and the firewall would block other
     computers, the program adds a rule for itself (Windows asks for administrator rights once).
     The rule covers every port the server uses, including the passive ports. You can also open or
     remove it here. Installing for all users with `PuirkleFTP-Setup.exe` adds the rule straight away.
   - **Windows service**: *Install and start* runs the server in the background from boot, even
     when nobody is logged in. Windows asks for administrator rights. While the service runs, the
     window shows and changes the service's sessions, log and settings. Before installing, put
     `PuirkleFTP-Server.exe` somewhere it will stay, such as `C:\Program Files\PuirkleFTP`,
     because the service runs that exact file.

To let people connect from the internet, also forward the port and the passive port range
(50000–50100 by default), plus the SFTP and web page ports if you use them, on your router, or open them in your cloud provider's firewall.

Server settings are kept in `%ProgramData%\PuirkleFTP\server.json`, with `server.log` and
`status.json` next to it. Settings from older versions in `%APPDATA%` are copied there once. User
passwords are stored as salted hashes. When the service is installed, that folder is limited to
administrators, SYSTEM and the user who installed it.

The server can also run without a window:

```powershell
PuirkleFTP-Server.exe --set-user alice s3cret D:\Shared
```

```powershell
PuirkleFTP-Server.exe --headless
```

Other options: `--install-service`, `--uninstall-service`, `--start-service`, `--stop-service`,
`--open-firewall`, `--close-firewall` (these need an administrator prompt),
`--reset-window-password` and `--help`.

## Updates

At startup, both programs check this repository's latest release (you can turn this off in Help /
Settings). When a newer version exists, a bar offers **Update now**. A portable copy downloads the
new `.exe`, replaces itself and restarts. An installed copy downloads the new `PuirkleFTP-Setup.exe`
and runs it quietly; if the server runs as a Windows service from that folder, Setup stops it and
starts it again.

To publish a new version:

1. Raise `version` in `Cargo.toml`.
2. Commit the change.
3. Push a tag such as `v0.3.0`.

The GitHub Actions workflow then builds both programs and the installer, and attaches them to a
release.

## Build from source

Requires the Rust toolchain (https://rustup.rs). No other tools are needed: TLS and SSH are pure Rust.

```powershell
cargo build --release
```

Both programs end up in `target\release\`.

While working on the code, use the `fast` profile: it skips link-time optimisation and only
rebuilds what changed (a few seconds after a small change, instead of a couple of minutes).
The programs work the same, a little larger and slightly slower than a release build.

```powershell
cargo build --profile fast
```

They end up in `target\fast\`. Builds link with `rust-lld` (set in `.cargo\config.toml`), which
comes with Rust and is much quicker than Microsoft's linker.

To build the installer as well, install
[Inno Setup 6.3+](https://jrsoftware.org/isinfo.php) and run:

```powershell
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" /DAppVersion=0.4.0 installer\PuirkleFTP.iss
```

The result is `target\installer\PuirkleFTP-Setup.exe`.

## Tests

```powershell
cargo test
```

There is also an end-to-end test that runs against a real server. It does a full round trip:
listing, folder download, resume, upload, rename and delete. The server's start folder must contain
`pub/hello.txt` and `pub/sub/big.bin` (5 MB). For example, using PuirkleFTP Server itself:

```powershell
$env:PUIRKLE_SERVER_DIR = "$env:TEMP\ptest"
```

```powershell
.\target\debug\PuirkleFTP-Server.exe --set-user tester testpass <folder>
```

```powershell
.\target\debug\PuirkleFTP-Server.exe --headless
```

Set the port to 2121 in `%TEMP%\ptest\server.json` before you start it. Then, in another window:

```powershell
$env:PUIRKLE_TEST_FTP = "localhost:2121:tester:testpass"
```

```powershell
$env:PUIRKLE_TEST_PROTO = "ftps-insecure"
```

```powershell
cargo test -- --ignored
```

`PUIRKLE_TEST_PROTO` can be `ftp`, `ftps-insecure` or `sftp`. Use `ftp` if you leave it unset.
The ignored tests also check parallel transfers, kept dates, permissions, search and speed limits.
`cargo test sync_live -- --ignored` checks folder sync (upload, changed files only, deletes,
download) and needs only an empty start folder. Set `PUIRKLE_TEST_ACTIVE=1` to use active FTP, or `PUIRKLE_TEST_PROXY=socks5:host:port` (or
`http:host:port`) to go through a proxy.

## Project layout

| File | What it does |
|------|--------------|
| `src/main.rs` | Client window setup |
| `src/app.rs` | Client UI: menus, connect bar, panes, trees, queue, dialogs, Site Manager |
| `src/ftp.rs` | Client background workers (browsing, search, and the parallel transfer pool) |
| `src/remote.rs` | One connection, whatever the protocol (FTP / FTPS / SFTP) |
| `src/sftp.rs` | SFTP over SSH (russh) |
| `src/local.rs` | Local folders and drives |
| `src/model.rs` | Shared types (Site, FileEntry, Protocol, ExistsAction) |
| `src/sites.rs` | Saved sites and preferences |
| `src/secret.rs` | Encrypting saved passwords (Windows DPAPI) |
| `src/fzimport.rs` | Import from FileZilla's Site Manager |
| `src/syncjob.rs` | Folder sync jobs, their window, and Task Scheduler entries |
| `src/i18n.rs`, `src/i18n_th.rs` | Translations (English, Thai) |
| `build.rs` | Icons and file details (publisher, version) for the two programs |
| `src/net.rs` | Proxy connections (SOCKS5 / HTTP CONNECT) |
| `src/limit.rs` | Speed limits |
| `src/update.rs` | Auto-update from GitHub releases (used by both programs) |
| `src/theme.rs` | Colours and style (used by both programs) |
| `src/shortcut.rs` | Start menu shortcut (used by both programs) |
| `src/start.rs` | Opens the window: Direct3D or OpenGL, error message box (used by both programs) |
| `src/server_main.rs` | Server entry point and command line |
| `src/server/ftpd.rs` | The FTP / FTPS server engine |
| `src/server/config.rs` | Server settings, users, certificate |
| `src/server/ui.rs` | Server window |
| `src/server/vfs.rs` | Users' folders (mounts) and permissions |
| `src/server/sftpd.rs` | The SFTP server (russh + russh-sftp), same users and folders |
| `src/server/webd.rs`, `src/server/web/` | The web page: users' files, share links, administrator |
| `src/server/shares.rs` | Share links (shares.json) |
| `src/server/totp.rs` | Two-factor login codes (TOTP, RFC 6238) |
| `src/server/history.rs` | Transfer history (history.jsonl, CSV export) |
| `src/server/alerts.rs` | Notifications to Discord, Telegram and webhooks |
| `src/server/ipfilter.rs` | IP allow / deny rules and auto-ban |
| `src/server/limit.rs` | Server speed limits |
| `src/server/runner.rs` | Headless / service loop: status file, log, live settings reload |
| `src/server/service.rs` | Windows service install, start, stop |
| `src/server/firewall.rs` | Windows Firewall rule for the server |
| `src/server/acme.rs` | Let's Encrypt certificates (ACME, HTTP-01) and automatic renewal |
| `installer/PuirkleFTP.iss` | Windows installer (Inno Setup) |
| `vendor/suppaftp` | suppaftp 6.3 with a fix for active-mode FTP on Windows |
