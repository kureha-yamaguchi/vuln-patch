#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* Direct responder entry point for the CHUNK_GET sibling site (H3). */
libspdm_return_t libspdm_get_response_chunk_get(
    libspdm_context_t *spdm_context,
    size_t request_size,
    const void *request,
    size_t *response_size,
    void *response);

static libspdm_context_t *g_ctx;
static void *g_scratch;

static void ensure_init(void)
{
    if (g_ctx != NULL) {
        return;
    }
    size_t ctx_size = libspdm_get_context_size();
    g_ctx = (libspdm_context_t *)malloc(ctx_size);
    if (g_ctx == NULL) {
        return;
    }
    libspdm_init_context(g_ctx);

    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_ctx);
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        libspdm_set_scratch_buffer(g_ctx, g_scratch, scratch_size);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    if (g_ctx == NULL) {
        return 0;
    }

    /* Need enough bytes to carve the controlling fields. */
    if (size < 16) {
        return 0;
    }

    libspdm_context_t *spdm_context = g_ctx;

    /* --- configure the responder so the handler reaches the copy path --- */

    /* Connection version 1.2 so libspdm_get_connection_version() passes the gate. */
    spdm_context->connection_info.version = (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);

    /* CHUNK_CAP must be advertised by both sides for the flag check. */
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;

    /* Normal response state and state past AFTER_CAPABILITIES. */
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    /* data_transfer_size drives how many bytes the handler tries to emit per chunk. */
    uint32_t data_transfer_size =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    if (data_transfer_size < sizeof(spdm_chunk_response_response_t)) {
        data_transfer_size = (uint32_t)sizeof(spdm_chunk_response_response_t) + 4;
    }
    spdm_context->local_context.capability.data_transfer_size = data_transfer_size;
    spdm_context->connection_info.capability.data_transfer_size = data_transfer_size;
    spdm_context->local_context.capability.max_spdm_msg_size = 0x100000;
    spdm_context->connection_info.capability.max_spdm_msg_size = 0x100000;

    /* --- set up the get_info so the CHUNK_GET handler pulls from a large message --- */

    libspdm_chunk_info_t *get_info = &spdm_context->chunk_context.get;

    /* chunk_in_use true: a transfer is already pending for CHUNK_GET to drain. */
    get_info->chunk_in_use = true;

    /* chunk_handle and chunk_seq_no from fuzz bytes; they must match the request. */
    uint8_t chunk_handle = data[2];
    uint16_t chunk_seq_no = (uint16_t)(data[3] | (data[4] << 8));
    get_info->chunk_handle = chunk_handle;
    get_info->chunk_seq_no = chunk_seq_no;

    /* bytes already transferred: fuzz controlled. */
    get_info->chunk_bytes_transferred =
        (uint32_t)(data[5] | (data[6] << 8) | (data[7] << 16));

    /* large_message_size is the TRUSTED length the handler copies against.
     * Make it fuzz-controlled and NOT clamped to the real allocation. */
    uint32_t declared_large_size =
        (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
        ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
    get_info->large_message_size = declared_large_size;

    /* Point the large_message at the real scratch large-message region so the
     * source over-read lands in a bounded allocation that ASan guards. The
     * handler trusts large_message_size, not the real capacity. */
    uint8_t *scratch_buffer = NULL;
    size_t scratch_buffer_size = 0;
    libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);

    uint32_t large_off = libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    uint32_t large_cap = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);

    if (scratch_buffer == NULL || large_cap == 0) {
        get_info->chunk_in_use = false;
        return 0;
    }

    get_info->large_message = scratch_buffer + large_off;
    get_info->large_message_capacity = large_cap;

    /* Oracle: if the declared large_message_size exceeds the real capacity,
     * any correct implementation must either error out or clamp; the copy
     * length must never exceed what is really allocated. Record the stated
     * assumption the handler makes before we invoke it. */
    int oversized = (declared_large_size > large_cap) ||
                    (get_info->chunk_bytes_transferred > declared_large_size);

    /* --- build the CHUNK_GET request container from fuzz bytes --- */
    /* spdm_chunk_get_request_t: header(4: ver,code,param1=chunk_handle,param2)
     * then chunk_seq_no (uint16). */
    spdm_chunk_get_request_t chunk_get_request;
    memset(&chunk_get_request, 0, sizeof(chunk_get_request));
    chunk_get_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_get_request.header.request_response_code = SPDM_CHUNK_GET;
    chunk_get_request.header.param1 = chunk_handle;
    chunk_get_request.header.param2 = 0;
    chunk_get_request.chunk_seq_no = chunk_seq_no;

    size_t request_size = sizeof(chunk_get_request);

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    libspdm_return_t status = libspdm_get_response_chunk_get(
        spdm_context,
        request_size, &chunk_get_request,
        &response_size, response);

    /* Metamorphic / consistency oracle: if the handler returned SUCCESS while
     * the trusted large_message_size was impossible relative to the real
     * allocation, that is a latent over-read even if ASan happened not to
     * trip this run. Any correct responder must reject such state. */
    if (status == LIBSPDM_STATUS_SUCCESS && oversized) {
        fprintf(stderr,
                "[oracle:chunk_get_trusted_len] success with large_message_size=%u "
                "cap=%u bytes_transferred=%u\n",
                declared_large_size, large_cap, get_info->chunk_bytes_transferred);
        abort();
    }

    /* Do not leave dangling state that points at a freed/owned buffer for the
     * next iteration. */
    get_info->chunk_in_use = false;
    get_info->large_message = NULL;
    get_info->large_message_size = 0;
    get_info->large_message_capacity = 0;
    get_info->chunk_bytes_transferred = 0;

    return 0;
}