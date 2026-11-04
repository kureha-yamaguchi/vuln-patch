#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"

/* Device IO stubs - never actually used because we call the handler directly,
 * but required by libspdm_register_device_io_func signatures. */
static libspdm_return_t fuzz_send_message(void *spdm_context, size_t message_size,
                                          const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t fuzz_receive_message(void *spdm_context, size_t *message_size,
                                             void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    void *spdm_context;
    size_t context_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    const spdm_chunk_send_request_t *chunk_send_request;

    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }

    /* Allocate and init a real SPDM context. */
    context_size = libspdm_get_context_size();
    spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(spdm_context))) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, fuzz_send_message, fuzz_receive_message);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        0, 0,
        NULL, NULL);

    /* Provide a scratch buffer -- the chunk_send handler copies into it. */
    scratch_buffer_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    scratch_buffer = malloc(scratch_buffer_size);
    if (scratch_buffer == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch_buffer, scratch_buffer_size);

    {
        libspdm_context_t *ctx = (libspdm_context_t *)spdm_context;

        /* Negotiated version 1.2 so the chunk handler is not short-circuited. */
        ctx->connection_info.version = (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
        ctx->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

        /* Enable CHUNK capability on both sides so the handler proceeds. */
        ctx->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        ctx->local_context.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

        ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

        /* Derive the per-request transfer / message-size limits directly from the
         * fuzzed chunk_size, exactly as the recorded PoC's test harness does. This
         * keeps the bytes->chunk_size->copy relationship that the PoC exploits. */
        chunk_send_request = (const spdm_chunk_send_request_t *)data;

        {
            uint32_t cs = chunk_send_request->chunk_size;
            /* Mirror the case1 sizing: data_transfer_size scaled to the header+chunk.
             * This is the window in which the OOB READ originally occurred. */
            ctx->local_context.capability.data_transfer_size =
                (uint32_t)(cs + sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t));
            ctx->local_context.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
        }
    }

    /* Anchor: pass the fuzzed bytes straight through as the chunk_send request,
     * the same construction the reference test uses (no re-encoding). */
    request = malloc(size);
    if (request == NULL) {
        free(scratch_buffer);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    response_size = sizeof(response);
    (void)libspdm_get_response_chunk_send(
        spdm_context,
        size, request,
        &response_size, response);

    /* Explore: re-enter the same handler a second time with the same parsed
     * state. The first call may have set send_info->chunk_in_use, driving the
     * second call down the "already in use" branch that also feeds copy_mem
     * via a different scratch offset -- a sibling route into the same region. */
    response_size = sizeof(response);
    (void)libspdm_get_response_chunk_send(
        spdm_context,
        size, request,
        &response_size, response);

    free(request);
    free(scratch_buffer);
    free(spdm_context);
    return 0;
}