#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "internal/libspdm_common_lib.h"

/* Public-ish entry declared in responder lib; reach the crash frame directly. */
libspdm_return_t libspdm_get_response_chunk_send(
    libspdm_context_t *spdm_context,
    size_t request_size,
    const void *request,
    size_t *response_size,
    void *response);

/*
 * Root cause: libspdm_get_response_chunk_send copies chunk_size bytes
 * (libspdm_copy_mem) into a scratch buffer whose size was derived from
 * local_context.capability.data_transfer_size, trusting that chunk_size and
 * large_message_size relationships hold. A crafted spdm_chunk_send_request_t
 * can make the copy read past the end of the (allocated) request buffer, or
 * write past the scratch region. We build a real context with the chunk cap
 * enabled, set connection version >= 1.2, and feed the fuzz bytes verbatim as
 * the request. We vary data_transfer_size / max_spdm_msg_size from the first
 * few bytes so the fuzzer can explore which sizing combination trips the copy.
 */

static libspdm_context_t *g_context = NULL;

static void setup_context(libspdm_context_t *ctx)
{
    libspdm_init_context(ctx);

    /* Enable chunk capability on the responder (local) side. */
    ctx->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    ctx->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    /* Connection must be AFTER_CAPABILITIES or later, version >= 1.2. */
    ctx->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    ctx->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Ensure no simultaneous get-chunk in use. */
    ctx->chunk_context.get.chunk_in_use = false;
    ctx->chunk_context.send.chunk_in_use = false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1) {
        return 0;
    }

    /* Allocate the context once; size is large and allocation can fail. */
    if (g_context == NULL) {
        size_t ctx_size = libspdm_get_context_size();
        g_context = (libspdm_context_t *)malloc(ctx_size);
        if (g_context == NULL) {
            return 0;
        }
    }
    memset(g_context, 0, libspdm_get_context_size());
    setup_context(g_context);

    /*
     * Derive the capability sizes from the leading fuzz bytes so the fuzzer
     * can steer the chunk_size vs data_transfer_size vs scratch relationship
     * that governs the copy length -- the heart of the root cause.
     */
    uint32_t dts = ((uint32_t)data[0] | ((uint32_t)data[1] << 8)) + 0x40;
    uint32_t max_msg = ((uint32_t)data[2] | ((uint32_t)data[3] << 8)) * 0x100 + 0x400;

    g_context->local_context.capability.data_transfer_size = dts;
    g_context->local_context.capability.max_spdm_msg_size = max_msg;
    g_context->connection_info.capability.data_transfer_size = dts;
    g_context->connection_info.capability.max_spdm_msg_size = max_msg;

    /*
     * Provide a scratch buffer sized per the library's own requirement so the
     * copy target is a real allocation (the crash was a READ overflow of the
     * src request buffer, but a bad scratch size can also make it a WRITE).
     */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_context);
    void *scratch = malloc(scratch_size);
    if (scratch == NULL) {
        return 0;
    }
    libspdm_set_scratch_buffer(g_context, scratch, scratch_size);

    /*
     * Copy the fuzz payload into an exactly-sized buffer so that any read past
     * request_size is caught by ASan at the true boundary (mirrors the PoC
     * which was sized tightly). We pass (buf, size) verbatim -- the bytes ARE
     * the spdm_chunk_send_request_t header plus large_message_size plus chunk.
     */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        free(scratch);
        return 0;
    }
    memcpy(request, data, size);
    size_t request_size = size;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    /* First call: initial chunk (chunk_in_use == false path). */
    libspdm_get_response_chunk_send(
        g_context, request_size, request, &response_size, response);

    /*
     * Re-entrant exploration: call again so the second invocation takes the
     * chunk_in_use == true continuation path, where large_message_size and
     * previously stored offsets drive a second copy_mem. This opens the
     * sibling route through the "already in progress" branch.
     */
    response_size = sizeof(response);
    libspdm_get_response_chunk_send(
        g_context, request_size, request, &response_size, response);

    free(request);
    free(scratch);
    return 0;
}