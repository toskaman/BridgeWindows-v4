# CrowPanel Advance 4.3 firmware (OpenBridge control panel)

Firmware for the [Elecrow CrowPanel Advance 4.3-inch HMI](https://www.elecrow.com/crowpanel-advance-4-3-hmi-esp32-800x480-ai-display-ips-touch-artificial-intelligent-screen.html)
(ESP32-S3, 800x480 touch screen). The panel runs the same v4 agent core as the other ESP32 builds
(`../proto`) and adds a touch screen of up to 8 tiles. OpenBridge on the PC decides what each tile does;
the panel only shows tiles and reports taps.

The panel talks to the PC over its USB cable (CH340, UART0, 115200 8N1). `../serial_gateway.py` relays
the bytes to the OpenBridge master over TCP. Wi-Fi is not used.

## Build

ESP-IDF 5.4.1. The pre-shared key and the agent id come from environment variables, so no secret is
stored in the repository. Without `OB_PSK` the firmware boots, shows "PSK not set" and does not connect.

```bash
export OB_PSK='<the same PSK as the OpenBridge master>'
export OB_AGENT_ID=CROWPANEL-43        # optional, this is the default
idf.py set-target esp32s3
idf.py build
```

On Windows `cmd.exe`, use `set OB_PSK=...` instead of `export`.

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
| `wm.probe` | none | Diagnostic for the wireless-module header (ESP32-H2 / C6): listens and sends an OpenThread CLI line and a Spinel request on GPIO19/20 at 115200 and 460800 baud, returns byte counts, the first bytes and a verdict (`spinel`, `cli`, `bytes`, `silent`). Takes about 6 s; the panel does not answer other calls meanwhile. |
| `wm.passthrough` | `baud` (9600 to 921600, default 115200), `swap` (bool, default false) | `{"ok":true,"baud":n,"tx":20,"rx":19,...}`. After the reply the panel stops serving OpenBridge and relays UART0 (the USB serial port) to UART1 on GPIO19/20 (`swap` puts TX on 19 and RX on 20), so a PC tool can talk to the wireless module directly. Reset the panel to leave. |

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

The v5 sealed channel is not implemented on ESP32 yet: the panel link is v4 (mutual HMAC and per-frame
MAC, no payload encryption). What has been checked on the real board is recorded in OpenBridge
`docs/evidence/`; nothing else is claimed.
