#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>
#include "internal/libspdm_responder_lib.h"

static uint16_t read_u16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    libspdm_context_t *context = NULL;
    uint8_t *scratch = NULL;
    uint8_t *response = NULL;
    size_t scratch_size, offset, response_size, retained_size;
    spdm_chunk_get_request_t request;

    if (!initialized) {
        int argc = 0;
        char **argv = NULL;
        FuzzerInitialize(&argc, &argv);
        initialized = 1;
    }

    if (size >= 12) {
        context = calloc(1, libspdm_get_context_size());
        if (context == NULL)
            goto anchor;

        libspdm_init_context(context);

        context->connection_info.version = SPDM_MESSAGE_VERSION_12;
        context->connection_info.connection_state =
            LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
        context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
        context->local_context.capability.flags =
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        context->connection_info.capability.flags =
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

        context->local_context.capability.data_transfer_size =
            64U + read_u16(data + 4);
        context->local_context.capability.max_spdm_msg_size =
            128U + read_u16(data + 6);

        scratch_size = libspdm_get_sizeof_required_scratch_buffer(context);
        if (scratch_size == 0 || scratch_size > 1048576)
            goto anchor;

        scratch = calloc(1, scratch_size);
        response = malloc(65536U + 256U);
        if (scratch == NULL || response == NULL)
            goto anchor;

        libspdm_set_scratch_buffer(context, scratch, scratch_size);
        offset = libspdm_get_scratch_buffer_large_message_offset(context);
        if (offset >= scratch_size)
            goto anchor;

        /* Keep the actual retained bytes and the advertised size distinct. */
        retained_size = size - 12;
        if (retained_size > scratch_size - offset)
            retained_size = scratch_size - offset;
        memcpy(scratch + offset, data + 12, retained_size);

        context->chunk_context.get.chunk_in_use = true;
        context->chunk_context.get.large_message_size = read_u32(data);
        context->chunk_context.get.chunk_seq_no = read_u16(data + 8);

        memset(&request, 0, sizeof(request));
        request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
        request.header.request_response_code = SPDM_CHUNK_GET;
        request.chunk_seq_no = read_u16(data + 8);

        response_size = 65536U + 256U;
        libspdm_get_response_chunk_get(context, sizeof(request), &request,
                                       &response_size, response);
    }

anchor:
    free(response);
    free(scratch);
    free(context);

    /* Preserve the reference target's byte-for-byte PoC mapping. */
    FuzzerTestOneInput(data, size);
    return 0;
}