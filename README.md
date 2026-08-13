# GymGate

GymGate connects a ZKTeco attendance terminal to an STM32 gym gate.

When a member is detected, GymGate reads the member ID, checks the stored
inside/outside state, and sends the correct command to the STM32:

```text
outside -> ENTER
inside  -> CLOSE
```

It also includes a small Persian web dashboard.

## Folders

- `cmd/gymgate` — Go application.
- `STM32_GYMGATE` — STM32 firmware project.
- `files` — installer helpers, simulator, and dashboard launcher.
- `tools` — protocol and capture test tools.

The STM32 source is independent from the Go application.

## Install on Windows

Keep these items together:

```text
install.bat
gymgate-win7.exe
files\
```

Install WinPcap 4.1.3 or Npcap first. Then right-click `install.bat` and choose
**Run as administrator**.

The installer:

- creates the `GymGate` startup task;
- starts GymGate;
- creates a desktop shortcut for the dashboard.

Open the dashboard at:

```text
http://127.0.0.1:8787/
```

To remove startup and the shortcut, run `uninstall.bat` as Administrator. It
does not delete `gym.db` or log files.

## Dashboard Controls

The dashboard shows the STM32 connection, COM port, current mode, members
inside, and recent activity.

Available controls:

- entrance (`ENTER`);
- exit (`CLOSE`);
- automatic mode (`AUTO`);
- manual mode (`MANUAL`);
- COM rediscovery.

The dashboard is local-only and is not exposed to the network.

## Test Without Hardware

Test only the web page:

```bat
gymgate-win7.exe --test-web
```

This uses a simulated STM32 and does not need Ethernet, WinPcap, COM, or the
physical board. Press `Ctrl+C` to stop.

Test the full network capture path with the WSL2 simulator:

```bash
python3 files/zk_virtual_device.py --same-listener \
  --enter-ip 192.168.1.201 --enter-port 4370
```

Then send an event in the simulator prompt:

```text
send enter 12345
```

`12345` is an example member ID. Real IDs come from the ZKTeco device.

To replay a capture without a ZKTeco device:

```bat
gymgate-win7.exe --replay "capture.ssp"
```

Replay uses a simulated STM32 by default. Add `--real-serial` to use the real
STM32 during replay.

## STM32 Serial Protocol

GymGate sends newline-terminated commands:

```text
PING
ENTER
CLOSE
AUTO
MANUAL
MODE?
```

The STM32 answers `OK` to control commands and answers `AUTO` or `MANUAL` to
`MODE?`.

## Configuration

Edit `cmd/gymgate/app/config.go` for device-specific settings.

| Setting | Default |
|---|---|
| ZKTeco device | `192.168.1.201:4370` |
| Serial speed | `115200` |
| COM ports | `COM1`–`COM10` |
| Dashboard | `127.0.0.1:8787` |
| Database | `gym.db` |

## Development

Run Go tests:

```bat
go test ./...
go vet ./...
```

The deployment build must use Go 1.20.x for Windows 7:

```powershell
$env:PATH = "C:\w64devkit\bin;" + $env:PATH
$env:CGO_ENABLED = "1"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CC = "C:\w64devkit\bin\gcc.exe"
$env:CGO_CFLAGS = "-I C:\WpdPack\Include -I C:\npcap-sdk\Include"
$env:CGO_LDFLAGS = "-L C:\WpdPack\Lib\x64 -L C:\npcap-sdk\Lib\x64"
go build -o gymgate-win7.exe ./cmd/gymgate
```

Go 1.21 and newer are not suitable for a clean Windows 7 machine.
