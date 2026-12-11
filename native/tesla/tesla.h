#ifndef TESLA_H
#define TESLA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TESLA_VIN_SIZE 17
#define TESLA_LOCAL_NAME_SIZE 18
#define TESLA_SHA1_SIZE 20
#define TESLA_SHA256_SIZE 32
#define TESLA_HMAC_SHA256_SIZE 32
#define TESLA_AES_KEY_SIZE 16
#define TESLA_GCM_NONCE_SIZE 12
#define TESLA_GCM_TAG_SIZE 16
#define TESLA_P256_PRIVATE_KEY_SIZE 32
#define TESLA_P256_PUBLIC_KEY_SIZE 65
#define TESLA_BLE_MAX_PAYLOAD 1024
#define TESLA_BLE_FRAME_SIZE (TESLA_BLE_MAX_PAYLOAD + 2)
#define TESLA_BLE_DEFAULT_MTU 20
#define TESLA_BLE_MAX_TX_CHUNK 1021
#define TESLA_BLE_TIMEOUT_MS 1000

enum tesla_error {
    TESLA_OK = 0,
    TESLA_ERR_ARGUMENT = -1,
    TESLA_ERR_BUFFER = -2,
    TESLA_ERR_KEY = -3,
    TESLA_ERR_AUTH = -4,
    TESLA_ERR_PROTO = -5,
    TESLA_ERR_TRUNCATED = -6,
    TESLA_ERR_OVERFLOW = -7,
    TESLA_ERR_TIMEOUT = -8,
    TESLA_ERR_TOO_LARGE = -9,
    TESLA_ERR_STATE = -10
};

int tesla_sha1(const void *data, size_t length, uint8_t out[TESLA_SHA1_SIZE]);
int tesla_sha256(const void *data, size_t length, uint8_t out[TESLA_SHA256_SIZE]);
int tesla_hmac_sha256(const void *key, size_t key_length,
                      const void *data, size_t data_length,
                      uint8_t out[TESLA_HMAC_SHA256_SIZE]);

/* AES-GCM encrypts/decrypts data in place. Decryption wipes data on failure. */
int tesla_aes128gcm_encrypt(const uint8_t key[TESLA_AES_KEY_SIZE],
                            const uint8_t nonce[TESLA_GCM_NONCE_SIZE],
                            const void *aad, size_t aad_length,
                            uint8_t *data, size_t data_length,
                            uint8_t tag[TESLA_GCM_TAG_SIZE]);
int tesla_aes128gcm_decrypt(const uint8_t key[TESLA_AES_KEY_SIZE],
                            const uint8_t nonce[TESLA_GCM_NONCE_SIZE],
                            const void *aad, size_t aad_length,
                            uint8_t *data, size_t data_length,
                            const uint8_t tag[TESLA_GCM_TAG_SIZE]);

int tesla_p256_public_key(const uint8_t private_key[TESLA_P256_PRIVATE_KEY_SIZE],
                          uint8_t public_key[TESLA_P256_PUBLIC_KEY_SIZE]);
/* Returns SHA1(ECDH X coordinate)[:16], as required by the Tesla protocol. */
int tesla_p256_shared_key(const uint8_t private_key[TESLA_P256_PRIVATE_KEY_SIZE],
                          const uint8_t peer_public_key[TESLA_P256_PUBLIC_KEY_SIZE],
                          uint8_t shared_key[TESLA_AES_KEY_SIZE]);
int tesla_session_info_key(const uint8_t shared_key[TESLA_AES_KEY_SIZE],
                           uint8_t out[TESLA_HMAC_SHA256_SIZE]);

/* vin is exactly 17 raw bytes; no terminating NUL is read or emitted. */
int tesla_ble_local_name(const uint8_t vin[TESLA_VIN_SIZE],
                         char name[TESLA_LOCAL_NAME_SIZE]);

typedef struct {
    const uint8_t *payload;
    uint16_t payload_length;
    uint16_t offset;
    uint16_t chunk_size;
} tesla_ble_tx;

/* mtu == 0 selects 20. Chunk size is min(mtu, 1024) - 3. */
int tesla_ble_tx_init(tesla_ble_tx *tx, const void *payload, size_t length,
                      uint16_t mtu);
/* Returns a positive chunk length, zero at end, or a negative error. */
int tesla_ble_tx_next(tesla_ble_tx *tx, uint8_t *out, size_t out_capacity);

typedef struct {
    uint8_t bytes[TESLA_BLE_FRAME_SIZE];
    uint16_t used;
    uint16_t expected;
    uint32_t started_ms;
    uint8_t active;
} tesla_ble_rx;

typedef struct {
    const uint8_t *data;
    uint16_t length;
} tesla_ble_frame;

void tesla_ble_rx_init(tesla_ble_rx *rx);
/*
 * Feeds a byte stream and reports exactly one complete frame per call.
 * *consumed bytes belong to that frame/error; callers retain the remainder.
 * Returns 1 for a frame, 0 when more bytes are needed, or a negative error.
 * A frame view remains valid until the next RX call. On timeout, no new input
 * is consumed and the same input can be retried after the error is handled.
 */
int tesla_ble_rx_feed(tesla_ble_rx *rx, const void *data, size_t length,
                      uint32_t now_ms, size_t *consumed,
                      tesla_ble_frame *frame);

typedef struct {
    const uint8_t *data;
    size_t length;
    size_t offset;
} tesla_pb_reader;

typedef struct {
    uint32_t number;
    uint8_t wire_type;
    union {
        uint64_t varint;
        uint64_t fixed64;
        uint32_t fixed32;
        struct {
            const uint8_t *data;
            size_t length;
        } bytes;
    } value;
} tesla_pb_field;

void tesla_pb_init(tesla_pb_reader *reader, const void *data, size_t length);
/* Returns 1 for a field, zero at end, or a negative malformed-input error. */
int tesla_pb_next(tesla_pb_reader *reader, tesla_pb_field *field);
int tesla_pb_uint32(const tesla_pb_field *field, uint32_t *out);
int tesla_pb_int32(const tesla_pb_field *field, int32_t *out);
int tesla_pb_sint32(const tesla_pb_field *field, int32_t *out);
int tesla_pb_fixed32(const tesla_pb_field *field, uint32_t *out);
int tesla_pb_bytes(const tesla_pb_field *field,
                   const uint8_t **data, size_t *length);

enum tesla_vehicle_field {
    TESLA_VEHICLE_BATTERY_RANGE = 1u << 0,
    TESLA_VEHICLE_EST_BATTERY_RANGE = 1u << 1,
    TESLA_VEHICLE_IDEAL_BATTERY_RANGE = 1u << 2,
    TESLA_VEHICLE_BATTERY_LEVEL = 1u << 3,
    TESLA_VEHICLE_USABLE_BATTERY_LEVEL = 1u << 4,
    TESLA_VEHICLE_INSIDE_TEMP = 1u << 5,
    TESLA_VEHICLE_OUTSIDE_TEMP = 1u << 6,
    TESLA_VEHICLE_SPEED = 1u << 7,
    TESLA_VEHICLE_POWER = 1u << 8,
    TESLA_VEHICLE_SPEED_FLOAT = 1u << 9
};

typedef struct {
    uint32_t present;
    uint32_t battery_range_bits;
    uint32_t est_battery_range_bits;
    uint32_t ideal_battery_range_bits;
    int32_t battery_level;
    int32_t usable_battery_level;
    uint32_t inside_temp_bits;
    uint32_t outside_temp_bits;
    uint32_t speed;
    int32_t power;
    uint32_t speed_float_bits;
} tesla_vehicle_data;

/* Unknown fields are skipped. Floats are exposed as raw IEEE-754 bits. */
int tesla_vehicle_data_parse(const void *data, size_t length,
                             tesla_vehicle_data *out);

/* Synchronous shared-memory operations exposed by native/bridge.c. */
enum tesla_rpc_operation {
    TESLA_RPC_SHA256 = 13,
    TESLA_RPC_P256_PUBLIC = 14,
    TESLA_RPC_P256_SHARED = 15,
    TESLA_RPC_SESSION_INFO = 16,
    TESLA_RPC_GCM_ENCRYPT = 17,
    TESLA_RPC_GCM_DECRYPT = 18,
    TESLA_RPC_HMAC_SHA256 = 19
};

int tesla_crypto_rpc(uint32_t operation, uint32_t argument,
                     void *data, size_t length,
                     void *output, size_t output_capacity,
                     size_t *output_length);

#ifdef __cplusplus
}
#endif

#endif
