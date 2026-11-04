#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"
#include <string.h>

extern uint32_t libspdm_append_managed_buffer(void *m_buffer,
                                               const void *buffer,
                                               size_t buffer_size);
extern void libspdm_reset_managed_buffer(void *m_buffer);

struct managed_storage {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t bytes[65535];
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    return FuzzerInitialize(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct managed_storage *managed;
    uint8_t *message;
    size_t declared, available, trailing;

    if (size < 4) {
        return 0;
    }

    /* Keep the declared chunk length independent of the supplied payload. */
    declared = (size_t)data[0] | ((size_t)data[1] << 8);
    trailing = (size_t)data[2] | ((size_t)data[3] << 8);
    available = size - 4;
    if (trailing > available) {
        trailing = available;
    }

    managed = malloc(sizeof(*managed));
    message = malloc(16 + trailing);
    if (managed == NULL || message == NULL) {
        free(message);
        free(managed);
        return 0;
    }

    managed->max_buffer_size = sizeof(managed->bytes);
    managed->buffer_size = 0;

    /* SPDM 1.2 CHUNK_SEND envelope followed by the available payload. */
    memset(message, 0, 16);
    message[0] = 0x12;
    message[2] = 0xee;
    message[8] = data[0];
    message[9] = data[1];
    message[12] = (uint8_t)trailing;
    message[13] = (uint8_t)(trailing >> 8);
    if (trailing != 0) {
        memcpy(message + 16, data + 4, trailing);
    }

    /* Exercise accumulation and its reset transition before the anchor. */
    (void)libspdm_append_managed_buffer(managed, message, 16);
    libspdm_reset_managed_buffer(managed);
    (void)libspdm_append_managed_buffer(managed, message + 16, declared);

    free(message);
    free(managed);

    /* Preserve the reference target's raw bytes-to-API mapping. */
    return FuzzerTestOneInput(data, size);
}