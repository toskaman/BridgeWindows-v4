idf_component_register(
    SRCS "main.c" "panel_ui.c" "wm_probe.c" "audio.c" "../../proto/obproto.cpp" "../../proto/sha256.cpp"
         "../../../../sealed_v5.c" "../../../../third_party/monocypher/monocypher.c"
    INCLUDE_DIRS "." "../../proto" "../../../.." "../../../../third_party/monocypher"
    REQUIRES esp_lcd esp_driver_uart esp_driver_i2c esp_driver_i2s esp_timer driver mbedtls
)

if(DEFINED ENV{OB_PSK} AND NOT "$ENV{OB_PSK}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_PSK="$ENV{OB_PSK}")
endif()

if(DEFINED ENV{OB_AGENT_ID} AND NOT "$ENV{OB_AGENT_ID}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_AGENT_ID="$ENV{OB_AGENT_ID}")
endif()

# v5 sealed channel (X25519 + XChaCha20-Poly1305) offered to the OpenBridge master.
target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_SEALED_V5=1)
if(DEFINED ENV{OB_REQUIRE_SEALED} AND "$ENV{OB_REQUIRE_SEALED}" STREQUAL "1")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OB_REQUIRE_SEALED=1)
endif()
