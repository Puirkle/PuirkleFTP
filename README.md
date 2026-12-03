# PuirkleFTP

A simple, friendly file transfer client and server for Windows, written in Rust.

- **PuirkleFTP** is the client. It speaks **FTP, FTPS and SFTP**. Your computer is on the
  left, the server is on the right, and transfers are at the bottom, like FileZilla but less cluttered.
- **PuirkleFTP Server** is an **FTP / FTPS server** with a small window for users, folders
  and permissions.

Both programs update themselves from this repository's releases.

## Download

Get `PuirkleFTP.exe` and `PuirkleFTP-Server.exe` from the
[latest release](https://github.com/Puirkle/PuirkleFTP/releases/latest).
Each is a single file and needs no installer.

## The client

- **Quick connect bar**: host, user, password, port and protocol. You can paste addresses such as
  `ftp://user@host:2121/folder` or `sftp://user@host/home/user`.
- **Protocols**:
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
  - **Site Manager** for saved servers
- **Easy transfers**:
  - Double-click a file, or drag files between the two sides
  - Drop files from Explorer onto the window
  - Use the Upload / Download buttons or the right-click menu
  - Folders are copied with everything inside them
- Transfers use their own connection, so you can keep browsing during big transfers.
- New folder, rename and delete on both sides. Files deleted on your computer go to the Recycle Bin.
- **Keyboard**: `Enter` opens, `Backspace` goes up, `F5` refreshes, `F2` renames, `Del` deletes, `Ctrl+A` selects all.

Saved sites live in `%APPDATA%\PuirkleFTP\sites.json`. Passwords are saved only if you tick
*Remember password*, and then they are stored as plain text.

## The server

1. Open **PuirkleFTP Server** and go to **Users**. Add a user with a password and the folder they may
   see. They see that folder as `/` and cannot leave it. Choose what they can do: download, upload,
   delete.
2. Click **▶ Start server**. The dashboard shows the address to connect to, who is connected, what
   they are transferring, and a **Kick** button.
3. Under **Settings** you can change:
   - the port (default 21)
   - whether only this PC or the whole network can connect
   - encryption: plain FTP, FTP and FTPS, or FTPS only. A self-signed certificate is made automatically;
     in PuirkleFTP, pick *FTPS (allow self-signed)*.
   - passive ports, public IP, connection limit, welcome message, and start on launch

Windows may ask whether to let the server through the firewall the first time it starts.
To let people connect from the internet, forward the port and the passive port range on your router.

Server settings are kept in `%APPDATA%\PuirkleFTP\server.json`. User passwords are stored as salted hashes.

The server can also run without a window:

```powershell
PuirkleFTP-Server.exe --set-user alice s3cret D:\Shared
```

```powershell
PuirkleFTP-Server.exe --headless
```

## Updates

At startup, both programs check this repository's latest release (you can turn this off in Help /
Settings). When a newer version exists, a bar offers **Update now**. The program downloads the new
`.exe`, replaces itself and restarts.

To publish a new version:

1. Raise `version` in `Cargo.toml`.
2. Commit the change.
3. Push a tag such as `v0.3.0`.

The GitHub Actions workflow then builds both programs and attaches them to a release.

## Build from source

Requires the Rust toolchain (https://rustup.rs). No other tools are needed: TLS and SSH are pure Rust.

```powershell
cargo build --release
```

Both programs end up in `target\release\`.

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

## Project layout

| File | What it does |
|------|--------------|
| `src/main.rs` | Client window setup |
| `src/app.rs` | Client UI: menus, connect bar, panes, trees, queue, dialogs, Site Manager |
| `src/ftp.rs` | Client background workers (browsing and the transfer queue) |
| `src/remote.rs` | One connection, whatever the protocol (FTP / FTPS) |
| `src/sftp.rs` | SFTP over SSH (russh) |
| `src/local.rs` | Local folders and drives |
| `src/model.rs` | Shared types (Site, FileEntry, Protocol, ExistsAction) |
| `src/sites.rs` | Saved sites and preferences |
| `src/update.rs` | Auto-update from GitHub releases (used by both programs) |
| `src/theme.rs` | Colours and style (used by both programs) |
| `src/server_main.rs` | Server entry point and command line |
| `src/server/ftpd.rs` | The FTP / FTPS server engine |
| `src/server/config.rs` | Server settings, users, certificate |
| `src/server/ui.rs` | Server window |
