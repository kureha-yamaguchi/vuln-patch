#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/*
 * H3: libspdm_get_response_chunk_get — the mirror of the chunk-send handler.
 *
 * Root cause: the chunk transfer code trusts stored large-message lengths and
 * chunk-offset arithmetic to stay consistent with the actual buffer allocation.
 * The CHUNK_GET responder copies
 *     min(data_transfer_size - hdr, large_message_size - chunk_bytes_transferred)
 * bytes out of get_info->large_message_buffer into the response, trusting
 * get_info->large_message_size and chunk_bytes_transferred to be consistent
 * with the real allocation.  There is no independent check against the real
 * allocation.
 *
 * This harness builds a CHUNK_GET container, sets chunk_context.get.chunk_in_use
 * with a large_message buffer whose declared size (large_message_size) is carved
 * directly from the fuzz bytes — deliberately allowed to exceed the real
 * allocation — then drives libspdm_get_response_chunk_get, a public entry point
 * that NO accepted harness calls.
 */

/* These functions are declared in the responder library public header. */
extern libspdm_return_t libspdm_get_response_chunk_get(
    libspdm_context_t *spdm_context,
    size_t request_size,
    const void *request,
    size_t *response_size,
    void *response);

static libspdm_context_t *g_spdm_context = NULL;
static void *g_scratch = NULL;

static void ensure_init(void)
{
    if (g_spdm_context != NULL) {
        return;
    }

    size_t ctx_size = libspdm_get_context_size();
    g_spdm_context = (libspdm_context_t *)malloc(ctx_size);
    if (g_spdm_context == NULL) {
        return;
    }
    memset(g_spdm_context, 0, ctx_size);

    if (libspdm_init_context(g_spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(g_spdm_context);
        g_spdm_context = NULL;
        return;
    }

    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_spdm_context);
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        memset(g_scratch, 0, scratch_size);
        libspdm_set_scratch_buffer(g_spdm_context, g_scratch, scratch_size);
    }
}

/* CHUNK_GET request wire layout (spdm_chunk_get_request_t):
 *   byte 0: spdm_version      (0x12)
 *   byte 1: request_response_code (SPDM_CHUNK_GET == 0x86)
 *   byte 2: param1 (chunk handle)
 *   byte 3: param2 (reserved)
 *   bytes 4..5: chunk_seq_no (LE16)
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    if (g_spdm_context == NULL) {
        return 0;
    }

    /* Need a minimal header of control bytes. */
    if (size < 10) {
        return 0;
    }

    /* --- Carve controlling fields directly from the fuzz input. --- */
    uint8_t chunk_handle = data[0];
    uint16_t chunk_seq_no = (uint16_t)(data[1] | ((uint16_t)data[2] << 8));

    /* data_transfer_size: the local capability that bounds how much is copied
     * out per chunk.  Owned by the fuzzer; left unclamped. */
    uint32_t data_transfer_size =
        (uint32_t)data[3] | ((uint32_t)data[4] << 8) |
        ((uint32_t)data[5] << 16) | ((uint32_t)data[6] << 24);

    /* large_message_size: the stored response total length.  Deliberately
     * allowed to be larger than the real allocation we make below, so this
     * site sees a value that violates the trusted-length assumption. */
    uint32_t declared_large_size =
        (uint32_t)data[7] | ((uint32_t)data[8] << 8) |
        ((uint32_t)(size >= 10 ? data[9] : 0) << 16);

    /* chunk_bytes_transferred: how much has already been delivered. */
    uint32_t chunk_bytes_transferred = 0;
    if (size >= 12) {
        chunk_bytes_transferred =
            (uint32_t)data[10] | ((uint32_t)data[11] << 8);
    }

    /* Remaining payload is the real large-message data allocation. */
    const uint8_t *payload = data + 12;
    size_t payload_len = (size > 12) ? (size - 12) : 0;

    /* Allocate the actual large_message buffer from the real (small) payload.
     * The DECLARED large_message_size is taken from fuzz bytes and may exceed
     * this real allocation — that is the whole point of the sibling test. */
    size_t real_alloc = payload_len + 1; /* +1 so at least 1 byte allocated */
    uint8_t *large_msg = (uint8_t *)malloc(real_alloc);
    if (large_msg == NULL) {
        return 0;
    }
    if (payload_len > 0) {
        memcpy(large_msg, payload, payload_len);
    }

    libspdm_context_t *ctx = g_spdm_context;

    /* --- Put the connection/capability state into the branch we want. --- */
    ctx->connection_info.version = (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    ctx->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* CHUNK capability on both sides so the flag check passes. */
    ctx->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    ctx->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    ctx->local_context.capability.data_transfer_size = data_transfer_size;
    ctx->local_context.capability.max_spdm_msg_size = 0x1000000;

    /* --- Set up the chunk-get in-use state with the trusted (fuzzed) lengths. */
    libspdm_chunk_info_t *get_info = &ctx->chunk_context.get;
    get_info->chunk_in_use = true;
    get_info->chunk_handle = chunk_handle;
    get_info->chunk_seq_no = chunk_seq_no;
    get_info->large_message = large_msg;
    get_info->large_message_size = declared_large_size;
    get_info->chunk_bytes_transferred = chunk_bytes_transferred;

    /* chunk_send must NOT be in use or chunk-get path bails early. */
    ctx->chunk_context.send.chunk_in_use = false;

    /* --- Build the CHUNK_GET request container. --- */
    uint8_t request[16];
    memset(request, 0, sizeof(request));
    request[0] = SPDM_MESSAGE_VERSION_12;      /* spdm_version */
    request[1] = SPDM_CHUNK_GET;               /* request_response_code */
    request[2] = chunk_handle;                 /* param1 = chunk handle */
    request[3] = 0;                            /* param2 reserved */
    request[4] = (uint8_t)(chunk_seq_no & 0xff);
    request[5] = (uint8_t)((chunk_seq_no >> 8) & 0xff);

    size_t request_size = 8; /* >= sizeof(spdm_chunk_get_request_t) */

    static uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);
    memset(response, 0, sizeof(response));

    (void)libspdm_get_response_chunk_get(
        ctx, request_size, request, &response_size, response);

    /* Tear down the dangling pointer we injected so the library does not
     * dereference freed memory on a later call. */
    get_info->chunk_in_use = false;
    get_info->large_message = NULL;
    get_info->large_message_size = 0;
    get_info->chunk_bytes_transferred = 0;

    free(large_msg);
    return 0;
}