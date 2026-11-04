#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>

/* The managed-buffer header precedes its storage. */
struct harness_managed_buffer {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t storage[65535u + 4u];
};

extern uint32_t libspdm_append_managed_buffer(void *m_buffer,
                                              const void *buffer,
                                              size_t buffer_size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    return FuzzerInitialize(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct harness_managed_buffer managed;

    if (size >= 2 && size <= 65536u) {
        size_t declared_length = (size_t)data[0] | ((size_t)data[1] << 8);
        size_t actual_length = size - 2;
        uint8_t *message = malloc(4 + actual_length);

        if (message != NULL) {
            /* Construct an SPDM 1.2 CHUNK_SEND header, followed by the
             * unmodified fuzz-controlled payload. The two input bytes
             * advertise its length independently of its actual size. */
            message[0] = 0x12;
            message[1] = 0x85;
            message[2] = 0;
            message[3] = 0;
            memcpy(message + 4, data + 2, actual_length);

            managed.max_buffer_size = sizeof(managed.storage);
            managed.buffer_size = 0;
            (void)libspdm_append_managed_buffer(&managed, message, 4);
            (void)libspdm_append_managed_buffer(&managed, message + 4,
                                                declared_length);

            free(message);
        }
    }

    /* Preserve the reference target's byte-for-byte input mapping. */
    return FuzzerTestOneInput(data, size);
}