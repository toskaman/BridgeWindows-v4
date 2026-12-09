# Heltec WiFi LoRa 32 V4R8 (HP 868 MHz) — OpenBridge Agent

Native ESP-IDF 5.5+ firmware for **Heltec WiFi LoRa 32 V4R8** (`ESP32-S3R8`, 16 MB QIO Flash, 8 MB Octal PSRAM, Semtech `SX1262`, `KCT8103L` FEM + 868 MHz SAW filter, 128x64 OLED).

## Transports & Security
- **Native USB-Serial-JTAG** (`GPIO19/20`, no CP2102): emits `OB-SER-SYNC\r\n` and speaks framed OpenBridge RPCs via `../serial_gateway.py`.
- **Wi-Fi STA TCP**: NVS-provisioned via `heltec.set_wifi` and connects directly to OpenBridge `:9876`.
- **v5 Sealed Channel**: X25519 + HKDF-SHA256 + XChaCha20-Poly1305 (`OB_SEALED_V5=1`).
- **LoRa Presets & Sync Words**: `lora.config` supports `eu868_default` (`868 MHz`, `SF7`, `BW125`, `preamble_len=8`, `private` `0x1424`), `meshtastic_eu868_longfast` (`869.525 MHz`, `SF11`, `BW250`, `preamble_len=16`, `meshtastic` `0x24B4`), and `public` (`0x3444`).

## Hardware Pinout (V4R8)
- SX1262 SPI: `NSS=8`, `SCK=9`, `MOSI=10`, `MISO=11`, `RST=12`, `BUSY=13`, `DIO1=14`
- FEM (`KCT8103L`): `VFEM_CTRL=7`, `FEM_CSD=2`, `PA_CTX=5` (`-DOB_HELTEC_GC1109=1` moves `PA_CTX` to `46` for V4.2)
- OLED SSD1306: `Vext=40` (active LOW), `SDA=17`, `SCL=18`, `RST=21`
- LED: `GPIO46`, VBAT ADC: `GPIO1` (`ADC1_CH0`)

## Build & Flash
Always attach the **868 MHz antenna** before powering the board.

```powershell
$env:OB_PSK = "<your >=16-char PSK>"
idf.py set-target esp32s3
idf.py build
idf.py -p COMx flash
```
