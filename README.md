# LUKS2 Mounter for Windows

Open a LUKS-encrypted Linux USB drive on Windows 10 and 11. This free, open source
program unlocks a LUKS2 disk and mounts its ext4 file system as an ordinary drive
letter, for reading and writing. It runs natively: no WSL, no virtual machine.

**[Download the installer](https://github.com/drimding/luks2-mounter-windows/releases/latest/download/LUKS2-Mounter-Setup.exe)**
(64-bit Windows 10 or 11) · [All releases](https://github.com/drimding/luks2-mounter-windows/releases)

![The main window](docs/screenshot.png)

> [!WARNING]
> Writing to ext4 is new and has been tried on few real disks. Keep a backup of
> anything you cannot afford to lose.

## Installing

Run `LUKS2-Mounter-Setup.exe`. It contains everything the program needs,
including [WinFsp](https://github.com/winfsp/winfsp), the driver that provides
the drive letter, so no internet connection is required. Setup changes the system
in two ways: it installs the WinFsp driver, unless the same or a newer version is
already there, and registers the mounting service with WinFsp.

The installer is not code-signed, so Windows SmartScreen may warn about an
unknown publisher: choose *More info*, then *Run anyway*. Each release lists the
SHA-256 checksum of the installer.

Uninstalling leaves WinFsp in place, because other programs may use it. It has
its own entry in *Installed apps*.

## Using it

1. Plug in the disk and start **LUKS2 Mounter for Windows**.
2. Pick the disk and a free drive letter, type the passphrase, press **Mount**.
3. When you are done, press **Unmount** and wait for "Unmounted." before you
   unplug the disk.

The disk stays mounted when you close the window; open it again to unmount.

Good to know:

* The window is in English or Ukrainian, as chosen in Setup. The link in its lower
  right corner switches the language.
* "Wrong passphrase" is often a wrong keyboard layout: press **Show** to see what
  you typed.
* There is no Recycle Bin on the mounted drive: deleted files are gone.
* If the disk was unplugged without unmounting, mount it again to let the file
  system recover. A file that was being written at that moment may be incomplete.
* A disk on which Linux has recorded file system errors is refused. Repair it
  with `e2fsck` on Linux first.
* File names that differ only in case are treated as one name, as Windows
  expects. Linux permissions are kept but not enforced.

## What is supported

| | |
|---|---|
| Disk | USB disk whose **first partition** is the LUKS volume |
| Encryption | LUKS2, `aes-xts-plain64` with a 512-bit key, Argon2id key slots, SHA-256 |
| Unlocking | Passphrase only (no key files or tokens) |
| File system | ext4 with extents and a journal, directly on the LUKS volume (no LVM) |

LUKS1, other ciphers and other file systems are not supported. Formatting and
changing passphrases are not either: use `cryptsetup` on Linux.

## Security notes

* The passphrase goes to the mounting service through the WinFsp launcher's local
  named pipe. It is never put on a command line or written to disk.
* While the disk is mounted, every user of the computer can read and change its
  files.
* The mounting service runs as SYSTEM, because raw disk access requires it, and
  any local user can ask it to mount a disk.
* Diagnostics go to `C:\ProgramData\luks2-winfsp-service.log`.

## How it works

`gui.exe` asks the WinFsp launcher to start `luks2-winfsp.exe`, which unlocks the
LUKS2 volume, reads and writes the raw partition, and serves the file system
through WinFsp. The LUKS2 code is written in Rust; ext4 is handled by
[lwext4](https://github.com/gkostka/lwext4), vendored in `vendor/lwext4`.

Changes to file system structures go through the ext4 journal, and every write
goes straight to the disk, in order. That costs some write speed, and is what
allows the volume to recover from a power cut.

| Path | Contents |
|---|---|
| `src/bin/gui.rs` | The window |
| `src/main.rs` | Service entry point and command line |
| `src/luks2.rs` | LUKS2 header, key recovery, AES-XTS |
| `src/rwfs.rs`, `src/lwext4_shim.c` | Encrypted block device and lwext4 binding |
| `src/rwhost.rs` | Read-write WinFsp file system |
| `src/fs.rs`, `src/ext4.rs` | Separate read-only implementation |
| `installer/` | Inno Setup script |

## Building

You need 64-bit Windows, [Rust](https://rustup.rs) (MSVC toolchain) with the
Visual Studio C++ build tools, and LLVM (`winget install LLVM.LLVM`) to generate
the WinFsp bindings.

```powershell
cargo build --release
```

To build the installer, also install Inno Setup 6:

```powershell
winget install JRSoftware.InnoSetup --scope user
.\installer\build.ps1
```

The result is `installer\output\LUKS2-Mounter-Setup.exe`.

## Testing

The write tests create encrypted disk images, mount them on drive `W:`, and check
each one with `e2fsck`. They cover power cuts at arbitrary points, unplugging,
full disks, parallel access and the Windows tools people copy files with. They
need WinFsp and Cygwin's `e2fsprogs`:

```powershell
$env:E2FS_DIR = 'C:\cygwin64\usr\sbin'
$env:PATH += ';C:\cygwin64\bin'
cargo test --release -- --test-threads=1
```

`CUTS=<n>` sets the number of power cuts per run, `LUKS_SECTOR=4096` repeats the
tests with large encryption sectors, and `DRIVE=<letter>:` picks another drive.

## Releasing

Every push is built and tested by GitHub Actions, and the installer is attached
to the workflow run. To publish a release, set the version in `Cargo.toml` and
push a matching tag:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

## Code signing policy

Releases are not signed yet. The project is applying for free code signing
provided by [SignPath.io](https://about.signpath.io), with a certificate by
[SignPath Foundation](https://signpath.org). This is the policy for signed releases:

* Only installers built by [GitHub Actions](https://github.com/drimding/luks2-mounter-windows/actions)
  from a version tag in this repository are signed.
* Each release is approved for signing by hand.
* Only this project's own programs are signed. The bundled WinFsp package keeps
  the signature of its own publisher.

Committer, reviewer and approver: [Serhii Viontsek](https://github.com/drimding).
Contributions by others are reviewed before they are merged.

### Privacy

This program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it.

## Author and license

Copyright (C) 2026 [Serhii Viontsek](https://github.com/drimding), the author of
LUKS2 Mounter for Windows.

The program is free software under [GPL-3.0-or-later](LICENSE): you may use,
change and share it, as long as you share the source under the same licence and
**keep the attribution to the author with its link**, as set out
in [NOTICE](NOTICE). Third-party components are listed there too, and their
licence texts are installed with the program.

WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos:
<https://github.com/winfsp/winfsp>
