#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>

/* Keep SPDM context storage opaque; the library supplies its size and setup. */
typedef struct libspdm_context libspdm_context_t;
typedef uint32_t libspdm_return_t;
typedef libspdm_return_t (*libspdm_get_spdm_response_func)(
    libspdm_context_t *, size_t, const void *, size_t *, void *);

extern void libspdm_run_test_harness(void *, size_t);
extern size_t libspdm_get_context_size(void);
extern libspdm_return_t libspdm_init_context(void *);
extern size_t libspdm_get_sizeof_required_scratch_buffer(void *);
extern void libspdm_set_scratch_buffer(void *, void *, size_t);
extern void libspdm_get_scratch_buffer(void *, void **, size_t *);
extern void libspdm_test_responder_chunk_send_ack_setup_algo_state(
    libspdm_context_t *);
extern libspdm_return_t libspdm_get_response_chunk_send(
    libspdm_context_t *, size_t, const void *, size_t *, void *);
extern libspdm_get_spdm_response_func
libspdm_get_response_func_via_request_code(uint8_t);

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    return FuzzerInitialize(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size >= 16 && size <= 65536) {
        size_t context_size = libspdm_get_context_size();
        libspdm_context_t *context = NULL;
        void *scratch = NULL;
        uint8_t *continuation = NULL;

        if (context_size != 0) {
            context = calloc(1, context_size);
        }
        if (context != NULL) {
            size_t scratch_size;
            void *installed_scratch = NULL;
            size_t installed_size = 0;

            libspdm_init_context(context);
            scratch_size =
                libspdm_get_sizeof_required_scratch_buffer(context);
            if (scratch_size != 0) {
                scratch = calloc(1, scratch_size);
            }

            if (scratch != NULL) {
                uint8_t first[20] = {
                    0x12, 0x00, 0x85, 0x00, /* SPDM 1.2 CHUNK_SEND */
                    0x00, 0x00, 0x00, 0x00, /* handle, reserved, sequence 0 */
                    0x04, 0x00, 0x00, 0x00, /* four payload bytes */
                    0x80, 0x00, 0x00, 0x00, /* total message size: 128 */
                    0x12, 0x00, 0x84, 0x00  /* non-final first payload */
                };
                uint8_t response[4096];
                size_t response_size;
                uint32_t chunk_size = read_le32(data + 12);
                uint32_t extra_request_size = read_le32(data + 4);
                uint16_t sequence = (uint16_t)(
                    1u + (uint16_t)data[5] + ((uint16_t)data[6] << 8));
                size_t available = size - 16;
                size_t advertised_available =
                    (size_t)data[14] | ((size_t)data[15] << 8);
                size_t request_size =
                    (size_t)12 + chunk_size + extra_request_size;

                if (available > advertised_available) {
                    available = advertised_available;
                }

                libspdm_set_scratch_buffer(context, scratch, scratch_size);
                libspdm_test_responder_chunk_send_ack_setup_algo_state(context);

                /* Exercise the installed scratch-buffer route, not a
                 * replacement buffer maintained by this harness. */
                libspdm_get_scratch_buffer(
                    context, &installed_scratch, &installed_size);
                if (installed_scratch != NULL && installed_size != 0) {
                    response_size = sizeof(response);
                    libspdm_get_response_chunk_send(
                        context, sizeof(first), first,
                        &response_size, response);

                    continuation = malloc(12 + available);
                    if (continuation != NULL) {
                        libspdm_get_spdm_response_func handler;

                        continuation[0] = 0x12;
                        continuation[1] = data[1]; /* last-chunk attribute */
                        continuation[2] = 0x85;
                        continuation[3] = 0;
                        continuation[4] = 0;       /* same handle */
                        continuation[5] = 0;
                        continuation[6] = (uint8_t)sequence;
                        continuation[7] = (uint8_t)(sequence >> 8);
                        continuation[8] = (uint8_t)chunk_size;
                        continuation[9] = (uint8_t)(chunk_size >> 8);
                        continuation[10] = (uint8_t)(chunk_size >> 16);
                        continuation[11] = (uint8_t)(chunk_size >> 24);
                        if (available != 0) {
                            memcpy(continuation + 12, data + 16, available);
                        }

                        /* Dispatch the fuzz-derived continuation through the
                         * responder's request-code entry point. Its claimed
                         * request size is deliberately independent of the
                         * bytes allocated for its payload. */
                        handler =
                            libspdm_get_response_func_via_request_code(0x85);
                        if (handler == NULL) {
                            handler = libspdm_get_response_chunk_send;
                        }
                        response_size = sizeof(response);
                        handler(context, request_size, continuation,
                                &response_size, response);
                    }
                }
            }
        }

        free(continuation);
        free(scratch);
        free(context);
    }

    /* Preserve the recorded seed's original, unmodified bytes-to-API
     * mapping. The continuation route runs first so the seed exercises it
     * even when this anchored call reproduces the known crash. */
    libspdm_run_test_harness((void *)data, size);
    return 0;
}