idf_component_register(
    SRCS "main.c" "oled_ui.c" "sx1262_heltec.c"
         "../../crowpanel/main/wifi_link.c"
         "../../proto/obproto.cpp" "../../proto/sha256.cpp"
         "../../../../sealed_v5.c" "../../../../third_party/monocypher/monocypher.c"
    INCLUDE_DIRS "." "../../crowpanel/main" "../../proto" "../../../.." "../../../../third_party/monocypher"
    REQUIRES esp_driver_gpio esp_driver_spi esp_driver_i2c esp_driver_usb_serial_jtag
             esp_adc esp_timer mbedtls nvs_flash esp_wifi esp_netif esp_event lwip
)

if(DEFINED ENV{OB_WIFI_SSID} AND NOT "$ENV{OB_WIFI_SSID}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_WIFI_SSID="$ENV{OB_WIFI_SSID}")
endif()
if(DEFINED ENV{OB_WIFI_PASS} AND NOT "$ENV{OB_WIFI_PASS}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_WIFI_PASS="$ENV{OB_WIFI_PASS}")
endif()
if(DEFINED ENV{OB_MASTER_HOST} AND NOT "$ENV{OB_MASTER_HOST}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_MASTER_HOST="$ENV{OB_MASTER_HOST}")
endif()
if(DEFINED ENV{OB_MASTER_PORT} AND NOT "$ENV{OB_MASTER_PORT}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_MASTER_PORT=$ENV{OB_MASTER_PORT})
endif()

if(DEFINED ENV{OB_PSK} AND NOT "$ENV{OB_PSK}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_PSK="$ENV{OB_PSK}")
endif()

if(DEFINED ENV{OB_AGENT_ID} AND NOT "$ENV{OB_AGENT_ID}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_AGENT_ID="$ENV{OB_AGENT_ID}")
endif()

if(DEFINED ENV{OB_HELTEC_GC1109} AND "$ENV{OB_HELTEC_GC1109}" STREQUAL "1")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_HELTEC_GC1109=1)
endif()

# v5 sealed channel (X25519 + XChaCha20-Poly1305) offered to the OpenBridge master.
target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_SEALED_V5=1)
if(DEFINED ENV{OB_REQUIRE_SEALED} AND "$ENV{OB_REQUIRE_SEALED}" STREQUAL "1")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_REQUIRE_SEALED=1)
endif()
