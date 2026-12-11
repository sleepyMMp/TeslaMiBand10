#include "tesla.h"

#include <string.h>

static int check_output(void *output, size_t capacity, size_t needed)
{
    if (output == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    if (capacity < needed) {
        return TESLA_ERR_BUFFER;
    }
    return TESLA_OK;
}

int tesla_crypto_rpc(uint32_t operation, uint32_t argument,
                     void *data, size_t length,
                     void *output, size_t output_capacity,
                     size_t *output_length)
{
    uint8_t *bytes = (uint8_t *)data;
    uint8_t *out = (uint8_t *)output;
    size_t needed;
    size_t payload_length;
    int result;

    if (output_length == 0 || (data == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    *output_length = 0;
    switch (operation) {
    case TESLA_RPC_SHA256:
        if (argument != 0) {
            return TESLA_ERR_ARGUMENT;
        }
        result = check_output(output, output_capacity, TESLA_SHA256_SIZE);
        if (result == TESLA_OK) {
            result = tesla_sha256(data, length, out);
        }
        if (result == TESLA_OK) {
            *output_length = TESLA_SHA256_SIZE;
        }
        return result;
    case TESLA_RPC_P256_PUBLIC:
        if (argument != 0 || length != TESLA_P256_PRIVATE_KEY_SIZE) {
            return TESLA_ERR_ARGUMENT;
        }
        result = check_output(output, output_capacity, TESLA_P256_PUBLIC_KEY_SIZE);
        if (result == TESLA_OK) {
            result = tesla_p256_public_key(bytes, out);
        }
        if (result == TESLA_OK) {
            *output_length = TESLA_P256_PUBLIC_KEY_SIZE;
        }
        return result;
    case TESLA_RPC_P256_SHARED:
        if (argument != 0 || length != TESLA_P256_PRIVATE_KEY_SIZE +
                                      TESLA_P256_PUBLIC_KEY_SIZE) {
            return TESLA_ERR_ARGUMENT;
        }
        result = check_output(output, output_capacity, TESLA_AES_KEY_SIZE);
        if (result == TESLA_OK) {
            result = tesla_p256_shared_key(
                bytes, bytes + TESLA_P256_PRIVATE_KEY_SIZE, out);
        }
        if (result == TESLA_OK) {
            *output_length = TESLA_AES_KEY_SIZE;
        }
        return result;
    case TESLA_RPC_SESSION_INFO:
        if (argument != 0 || length != TESLA_AES_KEY_SIZE) {
            return TESLA_ERR_ARGUMENT;
        }
        result = check_output(output, output_capacity, TESLA_HMAC_SHA256_SIZE);
        if (result == TESLA_OK) {
            result = tesla_session_info_key(bytes, out);
        }
        if (result == TESLA_OK) {
            *output_length = TESLA_HMAC_SHA256_SIZE;
        }
        return result;
    case TESLA_RPC_GCM_ENCRYPT:
    case TESLA_RPC_GCM_DECRYPT:
        if (argument > length || length < TESLA_AES_KEY_SIZE +
                                         TESLA_GCM_NONCE_SIZE + argument) {
            return TESLA_ERR_ARGUMENT;
        }
        payload_length = length - TESLA_AES_KEY_SIZE - TESLA_GCM_NONCE_SIZE - argument;
        bytes += TESLA_AES_KEY_SIZE + TESLA_GCM_NONCE_SIZE;
        if (operation == TESLA_RPC_GCM_DECRYPT) {
            if (payload_length < TESLA_GCM_TAG_SIZE) {
                return TESLA_ERR_ARGUMENT;
            }
            payload_length -= TESLA_GCM_TAG_SIZE;
            needed = payload_length;
        } else {
            if (payload_length > SIZE_MAX - TESLA_GCM_TAG_SIZE) {
                return TESLA_ERR_OVERFLOW;
            }
            needed = payload_length + TESLA_GCM_TAG_SIZE;
        }
        result = check_output(output, output_capacity, needed);
        if (result != TESLA_OK) {
            return result;
        }
        if (payload_length != 0) {
            memcpy(out, bytes + argument, payload_length);
        }
        if (operation == TESLA_RPC_GCM_ENCRYPT) {
            result = tesla_aes128gcm_encrypt(
                data, (const uint8_t *)data + TESLA_AES_KEY_SIZE,
                bytes, argument, out, payload_length, out + payload_length);
        } else {
            result = tesla_aes128gcm_decrypt(
                data, (const uint8_t *)data + TESLA_AES_KEY_SIZE,
                bytes, argument, out, payload_length,
                bytes + argument + payload_length);
        }
        if (result == TESLA_OK) {
            *output_length = needed;
        }
        return result;
    case TESLA_RPC_HMAC_SHA256:
        if (argument > length) {
            return TESLA_ERR_ARGUMENT;
        }
        result = check_output(output, output_capacity, TESLA_HMAC_SHA256_SIZE);
        if (result == TESLA_OK) {
            result = tesla_hmac_sha256(data, argument, bytes + argument,
                                       length - argument, out);
        }
        if (result == TESLA_OK) {
            *output_length = TESLA_HMAC_SHA256_SIZE;
        }
        return result;
    default:
        return TESLA_ERR_ARGUMENT;
    }
}
