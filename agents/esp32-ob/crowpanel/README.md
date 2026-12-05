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
python agents/esp32-ob/serial_gateway.py --serial-port COM8 - 127.0.0.1:9876
```

Start the gateway first, then reset the board (RESET button or unplug/replug the USB cable). This
version sends the `OB-SER-SYNC` marker once, at boot; a gateway that opens the port later never sees it
and the link does not come up. Sending the marker before every handshake attempt is the next fix.

## Methods

| Method | Params | Result |
|---|---|---|
| `panel.info` | none | model, width, height, touch, max_tiles, fw |
| `panel.set_tiles` | `title`, `tiles`: 1 to 8 of `{id, label, state}` | `{"ok":true,"tiles":n}` |
| `panel.set_state` | `id`, `state` | `{"ok":true}`; unknown id gives an "invalid params" error |
| `panel.poll` | none | `{"events":[{id,seq,ms}]}` (taps since the last poll; 32 kept, `"dropped":true` if more) |
| `panel.status` | `text` (64 characters max) | `{"ok":true}` |

Tile ids are 1 to 24 characters from `a-z 0-9 _ -`, labels 24 characters, states 16. A tile whose state
is `on` is drawn in the accent colour. `sys.ping`, `sys.diag` and the restricted `exec.run` allowlist of
the shared core still work. Params must be sent inside `params` (the OpenBridge `CrowPanel` adapter does
this), because a tile `id` at the top level would collide with the JSON-RPC request id.

## Status

The v5 sealed channel is not implemented on ESP32 yet: the panel link is v4 (mutual HMAC and per-frame
MAC, no payload encryption). What has been checked on the real board is recorded in OpenBridge
`docs/evidence/`; nothing else is claimed.
