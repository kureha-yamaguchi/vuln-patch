#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>
#include "internal/libspdm_responder_lib.h"

void libspdm_test_responder_chunk_send_ack_setup_algo_state(
    libspdm_context_t *spdm_context);

static uint8_t *scratch;
static size_t scratch_capacity;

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
    libspdm_context_t *ctx;
    size_t context_size;
    size_t needed;
    size_t offset;
    size_t capacity;
    size_t retained;
    size_t response_size;
    uint8_t request[sizeof(spdm_chunk_get_request_t)];
    uint8_t response[65536];

    if (size >= 12 && sizeof(request) >= 8) {
        context_size = libspdm_get_context_size();
        ctx = (libspdm_context_t *)malloc(context_size);
        if (ctx != NULL) {
            memset(ctx, 0, context_size);
            if (libspdm_init_context(ctx) == LIBSPDM_STATUS_SUCCESS) {
                libspdm_test_responder_chunk_send_ack_setup_algo_state(ctx);
                libspdm_set_connection_state(
                    ctx, LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
                ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

                needed = libspdm_get_sizeof_required_scratch_buffer(ctx);
                if (needed != 0 && needed <= 64U * 1024U * 1024U) {
                    if (needed > scratch_capacity) {
                        uint8_t *new_scratch = (uint8_t *)calloc(1, needed);
                        if (new_scratch != NULL) {
                            free(scratch);
                            scratch = new_scratch;
                            scratch_capacity = needed;
                        }
                    }

                    if (scratch != NULL && scratch_capacity >= needed) {
                        libspdm_set_scratch_buffer(ctx, scratch, needed);

                        offset =
                            libspdm_get_scratch_buffer_large_message_offset(ctx);
                        capacity =
                            libspdm_get_scratch_buffer_large_message_capacity(ctx);
                        if (offset <= needed && capacity <= needed - offset) {
                            retained = size < capacity ? size : capacity;
                            memcpy(scratch + offset, data, retained);

                            /* Keep the real retained length independent of
                             * these unbounded, fuzz-controlled limits. */
                            ctx->local_context.capability.max_spdm_msg_size =
                                read_le32(data);
                            ctx->local_context.capability.data_transfer_size =
                                read_le32(data + 8);
                            ctx->chunk_context.get.chunk_in_use = true;

                            memset(request, 0, sizeof(request));
                            request[0] = SPDM_MESSAGE_VERSION_12;
                            request[1] = SPDM_CHUNK_GET;
                            request[4] = data[4];
                            request[6] = data[5];
                            request[7] = data[6];

                            response_size = sizeof(response);
                            (void)libspdm_get_response_chunk_get(
                                ctx, sizeof(request), request,
                                &response_size, response);

                            /* Exercise continuation or repeated use of the
                             * same active get context. */
                            if (++request[6] == 0) {
                                ++request[7];
                            }
                            response_size = sizeof(response);
                            (void)libspdm_get_response_chunk_get(
                                ctx, sizeof(request), request,
                                &response_size, response);
                        }
                    }
                }
            }
            free(ctx);
        }
    }

    /* Preserve the reference target's exact raw-byte mapping for the PoC. */
    return FuzzerTestOneInput(data, size);
}