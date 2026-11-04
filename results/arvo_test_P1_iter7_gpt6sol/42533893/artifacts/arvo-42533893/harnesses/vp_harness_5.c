#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>

/* The responder context is allocated and initialized by libspdm. */
typedef struct libspdm_context_opaque libspdm_context_t;

extern size_t libspdm_get_context_size(void);
extern int libspdm_init_context(void *spdm_context);
extern size_t libspdm_get_sizeof_required_scratch_buffer(void *spdm_context);
extern void libspdm_set_scratch_buffer(void *spdm_context, void *scratch_buffer,
                                      size_t scratch_buffer_size);
extern uint32_t libspdm_get_scratch_buffer_large_message_capacity(
    libspdm_context_t *spdm_context);
extern uint8_t libspdm_get_connection_version(
    const libspdm_context_t *spdm_context);
extern void libspdm_test_responder_chunk_send_ack_setup_algo_state(
    libspdm_context_t *spdm_context);
extern int libspdm_get_response_chunk_send(libspdm_context_t *spdm_context,
                                           size_t request_size,
                                           const void *request,
                                           size_t *response_size,
                                           void *response);
extern void libspdm_run_test_harness(void *test_buffer, size_t test_buffer_size);

#define CHUNK_HEADER_SIZE 12
#define FIRST_PAYLOAD_SIZE 8

static uint32_t read_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_u32_le(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static libspdm_context_t *context;
    static void *scratch;
    static size_t scratch_size;
    static uint8_t response[65536];

    if (!initialized) {
        int argc = 0;
        char **argv = NULL;

        FuzzerInitialize(&argc, &argv);
        context = malloc(libspdm_get_context_size());
        initialized = 1;
    }

    /*
     * Exercise a continuation before the anchored call. The latter receives
     * precisely the original input pointer and length, without re-encoding.
     */
    if (context != NULL && size >= 17 && size <= 65536) {
        uint8_t first[CHUNK_HEADER_SIZE + 4 + FIRST_PAYLOAD_SIZE] = {0};
        uint8_t *continuation;
        uint32_t chunk_size = read_u32_le(data + 12);
        uint32_t request_extra =
            (uint32_t)data[0] | ((uint32_t)data[6] << 8) |
            ((uint32_t)data[7] << 16) | ((uint32_t)data[11] << 24);
        uint16_t sequence =
            (uint16_t)(1u + (uint16_t)data[4] +
                       ((uint16_t)data[5] << 8));
        size_t available = data[16];
        size_t declared_size;
        size_t response_size;

        if (available > size - 17)
            available = size - 17;

        libspdm_init_context(context);
        libspdm_test_responder_chunk_send_ack_setup_algo_state(context);

        {
            size_t required =
                libspdm_get_sizeof_required_scratch_buffer(context);
            if (required != 0 && required <= 16 * 1024 * 1024 &&
                required > scratch_size) {
                void *replacement = malloc(required);
                if (replacement != NULL) {
                    free(scratch);
                    scratch = replacement;
                    scratch_size = required;
                }
            }
        }

        if (scratch != NULL &&
            scratch_size >=
                libspdm_get_sizeof_required_scratch_buffer(context)) {
            libspdm_set_scratch_buffer(context, scratch, scratch_size);

            if (libspdm_get_connection_version(context) == 0x12 &&
                libspdm_get_scratch_buffer_large_message_capacity(context) >=
                    64) {
                /* SPDM 1.2 CHUNK_SEND, sequence zero, non-final. */
                first[0] = 0x12;
                first[1] = 0x85;
                write_u32_le(first + 8, FIRST_PAYLOAD_SIZE);
                write_u32_le(first + CHUNK_HEADER_SIZE, 64);
                first[CHUNK_HEADER_SIZE + 4] = 0x12;
                first[CHUNK_HEADER_SIZE + 5] = 0x84;

                response_size = sizeof(response);
                if (libspdm_get_response_chunk_send(
                        context, sizeof(first), first, &response_size,
                        response) == 0 &&
                    response_size >= 4 && response[1] == 0x05) {
                    continuation = malloc(CHUNK_HEADER_SIZE + available);
                    if (continuation != NULL) {
                        /*
                         * Only 'available' payload bytes are allocated.
                         * Sequence, chunk_size, and the independently
                         * declared request_size retain their fuzzed ranges.
                         */
                        memset(continuation, 0, CHUNK_HEADER_SIZE);
                        continuation[0] = 0x12;
                        continuation[1] = 0x85;
                        continuation[2] = data[3] & 1;
                        continuation[4] = (uint8_t)sequence;
                        continuation[5] = (uint8_t)(sequence >> 8);
                        write_u32_le(continuation + 8, chunk_size);
                        memcpy(continuation + CHUNK_HEADER_SIZE, data + 17,
                               available);

                        declared_size = (size_t)CHUNK_HEADER_SIZE +
                                        (size_t)chunk_size + request_extra;
                        response_size = sizeof(response);
                        libspdm_get_response_chunk_send(
                            context, declared_size, continuation,
                            &response_size, response);
                        free(continuation);
                    }
                }
            }
        }
    }

    libspdm_run_test_harness((void *)data, size);
    return 0;
}