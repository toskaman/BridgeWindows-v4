# CrowPanel Advance 4.3 firmware (OpenBridge control panel)

Firmware for the [Elecrow CrowPanel Advance 4.3-inch HMI](https://www.elecrow.com/crowpanel-advance-4-3-hmi-esp32-800x480-ai-display-ips-touch-artificial-intelligent-screen.html)
(ESP32-S3, 800x480 touch screen). The panel runs the same agent core as the other ESP32 builds
(`../proto`), built with the v5 sealed channel, and adds a touch screen of up to 8 tiles. OpenBridge on the PC decides what each tile does;
the panel only shows tiles and reports taps.

The panel talks to the PC over its USB cable (CH340, UART0, 115200 8N1). `../serial_gateway.py` relays
the bytes to the OpenBridge master over TCP. A Wi-Fi STA transport is also available; the OpenBridge
tutorial describes how to provision it.

## Build

ESP-IDF 5.5.6. The pre-shared key and the agent id come from environment variables, so no secret is
stored in the repository. Without `OB_PSK` the firmware boots, shows "PSK not set" and does not connect.

```bash
export OB_PSK='<the same PSK as the OpenBridge master>'
export OB_AGENT_ID=CROWPANEL-43        # optional, this is the default
idf.py set-target esp32s3
idf.py build
```

On Windows `cmd.exe`, use `set OB_PSK=...` instead of `export`.

With `CONFIG_ESP_CONSOLE_NONE=y` (the default in `sdkconfig.defaults`), ESP-IDF does not route UART0 to
its pins. `board_uart_init()` calls `uart_set_pin(UART_NUM_0, 43, 44, UART_PIN_NO_CHANGE,
UART_PIN_NO_CHANGE)` to put TX on GPIO43 and RX on GPIO44 (the CH340 USB-serial bridge). Keep that call:
without it, the ROM log still appears but the application stays silent and never connects.

The panel offers the v5 sealed channel (X25519 + XChaCha20-Poly1305, `../../../sealed_v5.c`) and falls back
to v4 only if the master does not take it. Build with `OB_REQUIRE_SEALED=1` in the environment to refuse
a plain v4 master too. At boot the sealed core checks its own test vectors; if that fails, v5 is not
offered, the status line says so, and `panel.info` reports `v5_selftest` (0 = passed). Before the
handshake the panel writes `OB-DIAG ...` lines on the serial port (start, v5 self-test result); the
gateway skips everything before the `OB-SER-SYNC` marker.

## Flash

```bash
idf.py -p COM8 flash
```

or, with the files from `build/`:

```bash
esptool --chip esp32s3 -p COM8 -b 460800 write_flash --flash_mode dio --flash_freq 80m --flash_size 16MB \
  0x0 bootloader/bootloader.bin 0x8000 partition_table/partition-table.bin 0x10000 crowpanel.bin
```

Flashing replaces Elecrow's factory demo. Elecrow publishes the factory image in its
[CrowPanel Advance 4.3 repository](https://github.com/Elecrow-RD/CrowPanel-Advance-4.3-HMI-ESP32-S3-AI-Powered-IPS-Touch-Screen-800x480)
(`factory_firmware/`) if you want it back.

## Run

```bash
python agents/esp32-ob/serial_gateway.py --serial-port COM8 --forever - 127.0.0.1:9876
```

The firmware sends the `OB-SER-SYNC` marker before every handshake attempt (about every 12 s while no
master answers), so the gateway can be started before or after the board. `--forever` makes the gateway wait for the
next marker after a link drop instead of exiting.

## Methods

| Method | Params | Result |
|---|---|---|
| `panel.info` | none | model, width, height, touch, max_tiles, fw |
| `panel.set_tiles` | `title`, `tiles`: 1 to 8 of `{id, label, state}` | `{"ok":true,"tiles":n}` |
| `panel.set_state` | `id`, `state` | `{"ok":true}`; unknown id gives an "invalid params" error |
| `panel.poll` | none | `{"events":[{id,seq,ms}]}` (taps since the last poll; 32 kept, `"dropped":true` if more) |
| `panel.status` | `text` (64 characters max) | `{"ok":true}` |
| `panel.confirm` | `id`, `title` (40), `text` (160), `timeout_s` (5 to 300, default 60) | Shows an Approve / Reject dialog with a countdown; `{"ok":true,...}`, or `{"ok":false,"busy":true,"pending":id}` if one is already shown. The answer arrives in `panel.poll` as `{"id":..,"decision":"approve"/"reject"/"timeout"/"cancelled"}`. Only a tap on Approve gives `approve`; a lost link closes the dialog with no decision. |
| `panel.confirm_cancel` | `id` | `{"ok":true,"cancelled":bool}` |
| `panel.set_devices` | `devices`: 0 to 12 of `{id, name, kind, state, detail}` (`state`: online, offline, busy, error, unknown), optional `title` | `{"ok":true,"devices":n}`; a tap on a row appears in `panel.poll` with `"device":true` |
| `panel.set_view` | `view`: `tiles` or `devices` (the top-bar button switches too) | `{"ok":true,"view":...}` |
| `audio.tone` | `freq` (100 to 8000), `ms` (20 to 3000), `volume` (1 to 100) | Plays a sine on the speaker connector (NS4168, speaker power through the STC8). Function switch `00`. |
| `audio.level` | `ms` (100 to 3000), `slot` (0 default, 1) | Microphone level: `rms`, `peak`, `dbfs` (DC removed). |
| `audio.record` / `audio.read` | `ms` (100 to 5000) / `offset`, `len` (up to 2048) | Records 16 kHz mono s16le, then reads it back in base64 chunks. |
| `wm.probe` | none | Diagnostic for the wireless-module header (ESP32-H2 / C6): listens and sends an OpenThread CLI line and a Spinel request on GPIO19/20 at 115200 and 460800 baud, returns byte counts, the first bytes and a verdict (`spinel`, `cli`, `bytes`, `silent`). Takes about 6 s; the panel does not answer other calls meanwhile. |
| `wm.passthrough` | `baud` (9600 to 921600, default 115200), `swap` (bool, default false) | `{"ok":true,"baud":n,"tx":20,"rx":19,...}`. After the reply the panel stops serving OpenBridge and relays UART0 (the USB serial port) to UART1 on GPIO19/20 (`swap` puts TX on 19 and RX on 20), so a PC tool can talk to the wireless module directly. Reset the panel to leave. |

Buttons change colour when pressed and never move or grow (no theme grow, no transitions): geometry
animations force partial redraws over several frames, which looked like shaking on this panel.

Tile ids are 1 to 24 characters from `a-z 0-9 _ -`, labels 24 characters, states 16. A tile whose state
is `on` is drawn in the accent colour. `sys.ping`, `sys.diag` and the restricted `exec.run` allowlist of
the shared core still work. Params must be sent inside `params` (the OpenBridge `CrowPanel` adapter does
this), because a tile `id` at the top level would collide with the JSON-RPC request id.

## Wireless-module header

GPIO19/20 are also the ESP32-S3 native USB pins. The board's USB-C goes to the CH340K, not to the native
USB, so the firmware turns the USB Serial/JTAG peripheral off (`sdkconfig.defaults`) and releases its pads
before routing UART1 there.

The header is only connected when the function switch K1 is on `01` (S1 off, S0 on); with both off
GPIO19/20 go to the on-board microphone. On the board used for testing, setting either switch to ON
cut the 3.3 V rail (screen and LEDs off, ESP32-S3 silent), with or without a module fitted. The Elecrow
schematics (V1.0 to V1.3) show K1 only pulling SEL0/SEL1 up to 3.3 V against 10 kOhm pull-downs, so this
looks like a fault on that board, not a design or firmware behaviour; it is reported, not worked around.

## Status

The panel link is v5 sealed with an OpenBridge master that supports it (checked on the real board on
6 Dec, including a master that requires it). What has been checked on the real board is recorded in
OpenBridge `docs/evidence/`; nothing else is claimed.
