#include "tesla.h"

#include <string.h>

#include "bearssl_aead.h"
#include "bearssl_block.h"
#include "bearssl_ec.h"
#include "bearssl_hash.h"

#undef memcpy
#undef memset

static void secure_zero(void *data, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)data;
    while (length-- != 0) {
        *p++ = 0;
    }
}

void *memcpy(void *destination, const void *source, size_t length)
{
    uint8_t *d = (uint8_t *)destination;
    const uint8_t *s = (const uint8_t *)source;
    size_t i;
    for (i = 0; i < length; i++) {
        d[i] = s[i];
    }
    return destination;
}

void *__aeabi_memcpy4(void *destination, const void *source, size_t length)
{
    return memcpy(destination, source, length);
}

void *memset(void *destination, int value, size_t length)
{
    uint8_t *d = (uint8_t *)destination;
    size_t i;
    for (i = 0; i < length; i++) {
        d[i] = (uint8_t)value;
    }
    return destination;
}

int tesla_sha1(const void *data, size_t length, uint8_t out[TESLA_SHA1_SIZE])
{
    br_sha1_context context;
    if (out == 0 || (data == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    br_sha1_init(&context);
    br_sha1_update(&context, data, length);
    br_sha1_out(&context, out);
    return TESLA_OK;
}

int tesla_sha256(const void *data, size_t length, uint8_t out[TESLA_SHA256_SIZE])
{
    br_sha256_context context;
    if (out == 0 || (data == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    br_sha256_init(&context);
    br_sha256_update(&context, data, length);
    br_sha256_out(&context, out);
    return TESLA_OK;
}

int tesla_hmac_sha256(const void *key, size_t key_length,
                      const void *data, size_t data_length,
                      uint8_t out[TESLA_HMAC_SHA256_SIZE])
{
    uint8_t key_block[64];
    uint8_t pad[64];
    uint8_t inner[TESLA_SHA256_SIZE];
    br_sha256_context context;
    size_t i;

    if (out == 0 || (key == 0 && key_length != 0) ||
        (data == 0 && data_length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    memset(key_block, 0, sizeof key_block);
    if (key_length > sizeof key_block) {
        br_sha256_init(&context);
        br_sha256_update(&context, key, key_length);
        br_sha256_out(&context, key_block);
    } else if (key_length != 0) {
        memcpy(key_block, key, key_length);
    }
    for (i = 0; i < sizeof pad; i++) {
        pad[i] = (uint8_t)(key_block[i] ^ 0x36);
    }
    br_sha256_init(&context);
    br_sha256_update(&context, pad, sizeof pad);
    br_sha256_update(&context, data, data_length);
    br_sha256_out(&context, inner);
    for (i = 0; i < sizeof pad; i++) {
        pad[i] = (uint8_t)(key_block[i] ^ 0x5c);
    }
    br_sha256_init(&context);
    br_sha256_update(&context, pad, sizeof pad);
    br_sha256_update(&context, inner, sizeof inner);
    br_sha256_out(&context, out);
    secure_zero(key_block, sizeof key_block);
    secure_zero(pad, sizeof pad);
    secure_zero(inner, sizeof inner);
    secure_zero(&context, sizeof context);
    return TESLA_OK;
}

static int gcm_start(br_gcm_context *gcm, br_aes_small_ctr_keys *aes,
                     const uint8_t *key, const uint8_t *nonce,
                     const void *aad, size_t aad_length)
{
    if ((aad == 0 && aad_length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    br_aes_small_ctr_init(aes, key, TESLA_AES_KEY_SIZE);
    br_gcm_init(gcm, &aes->vtable, br_ghash_ctmul32);
    br_gcm_reset(gcm, nonce, TESLA_GCM_NONCE_SIZE);
    br_gcm_aad_inject(gcm, aad, aad_length);
    br_gcm_flip(gcm);
    return TESLA_OK;
}

int tesla_aes128gcm_encrypt(const uint8_t key[TESLA_AES_KEY_SIZE],
                            const uint8_t nonce[TESLA_GCM_NONCE_SIZE],
                            const void *aad, size_t aad_length,
                            uint8_t *data, size_t data_length,
                            uint8_t tag[TESLA_GCM_TAG_SIZE])
{
    br_aes_small_ctr_keys aes;
    br_gcm_context gcm;
    int result;
    if (key == 0 || nonce == 0 || tag == 0 ||
        (data == 0 && data_length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    result = gcm_start(&gcm, &aes, key, nonce, aad, aad_length);
    if (result != TESLA_OK) {
        return result;
    }
    br_gcm_run(&gcm, 1, data, data_length);
    br_gcm_get_tag(&gcm, tag);
    secure_zero(&aes, sizeof aes);
    secure_zero(&gcm, sizeof gcm);
    return TESLA_OK;
}

int tesla_aes128gcm_decrypt(const uint8_t key[TESLA_AES_KEY_SIZE],
                            const uint8_t nonce[TESLA_GCM_NONCE_SIZE],
                            const void *aad, size_t aad_length,
                            uint8_t *data, size_t data_length,
                            const uint8_t tag[TESLA_GCM_TAG_SIZE])
{
    br_aes_small_ctr_keys aes;
    br_gcm_context gcm;
    uint32_t valid;
    int result;
    if (key == 0 || nonce == 0 || tag == 0 ||
        (data == 0 && data_length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    result = gcm_start(&gcm, &aes, key, nonce, aad, aad_length);
    if (result != TESLA_OK) {
        return result;
    }
    br_gcm_run(&gcm, 0, data, data_length);
    valid = br_gcm_check_tag(&gcm, tag);
    secure_zero(&aes, sizeof aes);
    secure_zero(&gcm, sizeof gcm);
    if (valid != 1) {
        if (data_length != 0) {
            secure_zero(data, data_length);
        }
        return TESLA_ERR_AUTH;
    }
    return TESLA_OK;
}

static int valid_private_key(const uint8_t *private_key)
{
    static const uint8_t order[TESLA_P256_PRIVATE_KEY_SIZE] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };
    uint32_t nonzero = 0;
    uint32_t less = 0;
    uint32_t equal = 1;
    size_t i;
    for (i = 0; i < TESLA_P256_PRIVATE_KEY_SIZE; i++) {
        nonzero |= private_key[i];
        less |= equal & (uint32_t)(private_key[i] < order[i]);
        equal &= (uint32_t)(private_key[i] == order[i]);
    }
    return nonzero != 0 && less != 0;
}

int tesla_p256_public_key(const uint8_t private_key[TESLA_P256_PRIVATE_KEY_SIZE],
                          uint8_t public_key[TESLA_P256_PUBLIC_KEY_SIZE])
{
    if (private_key == 0 || public_key == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    if (!valid_private_key(private_key)) {
        return TESLA_ERR_KEY;
    }
    if (br_ec_p256_m15.mulgen(public_key, private_key,
                              TESLA_P256_PRIVATE_KEY_SIZE,
                              BR_EC_secp256r1) != TESLA_P256_PUBLIC_KEY_SIZE) {
        return TESLA_ERR_KEY;
    }
    return TESLA_OK;
}

int tesla_p256_shared_key(const uint8_t private_key[TESLA_P256_PRIVATE_KEY_SIZE],
                          const uint8_t peer_public_key[TESLA_P256_PUBLIC_KEY_SIZE],
                          uint8_t shared_key[TESLA_AES_KEY_SIZE])
{
    uint8_t point[TESLA_P256_PUBLIC_KEY_SIZE];
    uint8_t digest[TESLA_SHA1_SIZE];
    br_sha1_context sha;
    uint32_t valid;

    if (private_key == 0 || peer_public_key == 0 || shared_key == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    if (!valid_private_key(private_key)) {
        return TESLA_ERR_KEY;
    }
    memcpy(point, peer_public_key, sizeof point);
    valid = br_ec_p256_m15.mul(point, sizeof point, private_key,
                               TESLA_P256_PRIVATE_KEY_SIZE, BR_EC_secp256r1);
    if (valid != 1) {
        secure_zero(point, sizeof point);
        return TESLA_ERR_KEY;
    }
    br_sha1_init(&sha);
    br_sha1_update(&sha, point + 1, 32);
    br_sha1_out(&sha, digest);
    memcpy(shared_key, digest, TESLA_AES_KEY_SIZE);
    secure_zero(point, sizeof point);
    secure_zero(digest, sizeof digest);
    secure_zero(&sha, sizeof sha);
    return TESLA_OK;
}

int tesla_session_info_key(const uint8_t shared_key[TESLA_AES_KEY_SIZE],
                           uint8_t out[TESLA_HMAC_SHA256_SIZE])
{
    static const uint8_t label[] = {
        's', 'e', 's', 's', 'i', 'o', 'n', ' ', 'i', 'n', 'f', 'o'
    };
    return tesla_hmac_sha256(shared_key, TESLA_AES_KEY_SIZE,
                             label, sizeof label, out);
}

int tesla_ble_local_name(const uint8_t vin[TESLA_VIN_SIZE],
                         char name[TESLA_LOCAL_NAME_SIZE])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[TESLA_SHA1_SIZE];
    int result;
    size_t i;
    if (vin == 0 || name == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    result = tesla_sha1(vin, TESLA_VIN_SIZE, digest);
    if (result != TESLA_OK) {
        return result;
    }
    name[0] = 'S';
    for (i = 0; i < 8; i++) {
        name[1 + i * 2] = hex[digest[i] >> 4];
        name[2 + i * 2] = hex[digest[i] & 15];
    }
    name[TESLA_LOCAL_NAME_SIZE - 1] = 'C';
    return TESLA_OK;
}

int tesla_ble_tx_init(tesla_ble_tx *tx, const void *payload, size_t length,
                      uint16_t mtu)
{
    uint16_t effective_mtu;
    if (tx == 0 || (payload == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    if (length > TESLA_BLE_MAX_PAYLOAD) {
        return TESLA_ERR_TOO_LARGE;
    }
    effective_mtu = mtu == 0 ? TESLA_BLE_DEFAULT_MTU : mtu;
    if (effective_mtu < 4) {
        return TESLA_ERR_ARGUMENT;
    }
    if (effective_mtu > 1024) {
        effective_mtu = 1024;
    }
    tx->payload = (const uint8_t *)payload;
    tx->payload_length = (uint16_t)length;
    tx->offset = 0;
    tx->chunk_size = (uint16_t)(effective_mtu - 3);
    return TESLA_OK;
}

int tesla_ble_tx_next(tesla_ble_tx *tx, uint8_t *out, size_t out_capacity)
{
    size_t total;
    size_t remaining;
    size_t count;
    size_t i;
    if (tx == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    total = (size_t)tx->payload_length + 2;
    if (tx->offset >= total) {
        return 0;
    }
    if (out == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    remaining = total - tx->offset;
    count = remaining < tx->chunk_size ? remaining : tx->chunk_size;
    if (out_capacity < count) {
        return TESLA_ERR_BUFFER;
    }
    for (i = 0; i < count; i++) {
        size_t position = (size_t)tx->offset + i;
        if (position == 0) {
            out[i] = (uint8_t)(tx->payload_length >> 8);
        } else if (position == 1) {
            out[i] = (uint8_t)tx->payload_length;
        } else {
            out[i] = tx->payload[position - 2];
        }
    }
    tx->offset = (uint16_t)(tx->offset + count);
    return (int)count;
}

static void rx_reset(tesla_ble_rx *rx)
{
    rx->used = 0;
    rx->expected = 0;
    rx->active = 0;
}

void tesla_ble_rx_init(tesla_ble_rx *rx)
{
    if (rx != 0) {
        rx_reset(rx);
        rx->started_ms = 0;
    }
}

int tesla_ble_rx_feed(tesla_ble_rx *rx, const void *data, size_t length,
                      uint32_t now_ms, size_t *consumed,
                      tesla_ble_frame *frame)
{
    const uint8_t *input = (const uint8_t *)data;
    size_t taken = 0;
    size_t count;
    uint16_t payload_length;

    if (consumed != 0) {
        *consumed = 0;
    }
    if (rx == 0 || consumed == 0 || frame == 0 ||
        (data == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    if (rx->active &&
        (uint32_t)(now_ms - rx->started_ms) >= TESLA_BLE_TIMEOUT_MS) {
        rx_reset(rx);
        return TESLA_ERR_TIMEOUT;
    }
    if (rx->used < 2 && taken < length) {
        if (!rx->active) {
            rx->started_ms = now_ms;
            rx->active = 1;
        }
        count = 2 - rx->used;
        if (count > length) {
            count = length;
        }
        memcpy(rx->bytes + rx->used, input, count);
        rx->used = (uint16_t)(rx->used + count);
        taken = count;
        if (rx->used < 2) {
            *consumed = taken;
            return 0;
        }
        payload_length = (uint16_t)(((uint16_t)rx->bytes[0] << 8) |
                                    rx->bytes[1]);
        if (payload_length > TESLA_BLE_MAX_PAYLOAD) {
            rx_reset(rx);
            *consumed = taken;
            return TESLA_ERR_TOO_LARGE;
        }
        rx->expected = (uint16_t)(payload_length + 2);
    }
    if (rx->used < 2) {
        *consumed = taken;
        return 0;
    }
    if (rx->used < rx->expected && taken < length) {
        count = rx->expected - rx->used;
        if (count > length - taken) {
            count = length - taken;
        }
        memcpy(rx->bytes + rx->used, input + taken, count);
        rx->used = (uint16_t)(rx->used + count);
        taken += count;
    }
    *consumed = taken;
    if (rx->used < rx->expected) {
        return 0;
    }
    frame->data = rx->bytes + 2;
    frame->length = (uint16_t)(rx->expected - 2);
    rx_reset(rx);
    return 1;
}
