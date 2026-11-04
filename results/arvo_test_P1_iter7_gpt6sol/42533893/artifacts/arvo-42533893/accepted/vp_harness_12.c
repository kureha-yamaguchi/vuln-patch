#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>
#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    libspdm_context_t *ctx;
    libspdm_chunk_info_t *get_info;
    libspdm_error_struct_t last_error;
    spdm_chunk_get_request_t request;
    uint8_t response[16384];
    void *scratch;
    size_t context_size, scratch_size, response_size;
    size_t retained_size, copy_size;
    uint32_t offset, capacity;
    uint32_t declared_size, transfer_size;
    uint16_t sequence;

    if (!initialized) {
        int argc = 1;
        char program[] = "libspdm-chunk-get";
        char *argv_storage[] = { program, NULL };
        char **argv = argv_storage;
        FuzzerInitialize(&argc, &argv);
        initialized = 1;
    }

    if (size >= 24) {
        /*
         * Keep the PoC's CHUNK_SEND size field as the controlling value,
         * but construct a separate CHUNK_GET request. The scratch buffer
         * receives only bytes actually present in this input.
         */
        declared_size = read_le32(data + 8);
        transfer_size = read_le32(data + 12);
        sequence = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
        retained_size = size - 16;

        context_size = libspdm_get_context_size();
        ctx = calloc(1, context_size);
        if (ctx != NULL) {
            if (libspdm_init_context(ctx) == LIBSPDM_STATUS_SUCCESS) {
                ctx->connection_info.version = SPDM_MESSAGE_VERSION_12;
                ctx->connection_info.connection_state =
                    LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
                ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

                ctx->local_context.capability.flags |=
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP |
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
                ctx->connection_info.capability.flags |=
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP |
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

                ctx->local_context.capability.max_spdm_msg_size = 16384;
                ctx->local_context.capability.data_transfer_size = 8192;
                ctx->connection_info.capability.data_transfer_size =
                    transfer_size;

                scratch_size =
                    libspdm_get_sizeof_required_scratch_buffer(ctx);
                scratch = NULL;
                if (scratch_size != 0 && scratch_size <= 1024 * 1024)
                    scratch = calloc(1, scratch_size);

                if (scratch != NULL) {
                    libspdm_set_scratch_buffer(ctx, scratch, scratch_size);
                    offset =
                        libspdm_get_scratch_buffer_large_message_offset(ctx);
                    capacity =
                        libspdm_get_scratch_buffer_large_message_capacity(ctx);

                    if ((size_t)offset <= scratch_size &&
                        (size_t)capacity <= scratch_size - (size_t)offset) {
                        copy_size = retained_size;
                        if (copy_size > capacity)
                            copy_size = capacity;
                        memcpy((uint8_t *)scratch + offset,
                               data + 16, copy_size);

                        /* Exercise the error-state copy route before GET. */
                        memset(&last_error, 0, sizeof(last_error));
                        copy_size = size;
                        if (copy_size > sizeof(last_error))
                            copy_size = sizeof(last_error);
                        memcpy(&last_error, data, copy_size);
                        libspdm_set_last_spdm_error_struct(ctx, &last_error);

                        get_info = &ctx->chunk_context.get;
                        get_info->chunk_in_use = true;
                        get_info->chunk_handle = data[4];
                        get_info->chunk_seq_no = sequence;
                        get_info->large_message_size = declared_size;
                        get_info->bytes_sent = data[18];

                        memset(&request, 0, sizeof(request));
                        request.header.spdm_version =
                            SPDM_MESSAGE_VERSION_12;
                        request.header.request_response_code =
                            SPDM_CHUNK_GET;
                        request.chunk_handle = get_info->chunk_handle;
                        request.chunk_seq_no = sequence;

                        response_size = sizeof(response);
                        libspdm_get_response_chunk_get(
                            ctx, sizeof(request), &request,
                            &response_size, response);
                    }
                    free(scratch);
                }
            }
            free(ctx);
        }
    }

    /* Preserve the reference target's unmodified bytes-to-API mapping. */
    FuzzerTestOneInput(data, size);
    return 0;
}