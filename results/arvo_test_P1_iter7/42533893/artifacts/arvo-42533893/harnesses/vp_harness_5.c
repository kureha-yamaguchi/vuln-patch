#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"

/* Minimal local declarations for symbols reached via public headers that may
 * not be pulled in by the includes above. These match the project's own
 * signatures. */

/* The responder chunk-send entry point (crash frame). */
libspdm_return_t libspdm_get_response_chunk_send(
    libspdm_context_t *spdm_context,
    size_t request_size, const void *request,
    size_t *response_size, void *response);

#ifndef SPDM_MESSAGE_VERSION_12
#define SPDM_MESSAGE_VERSION_12 0x12
#endif

#ifndef SPDM_CHUNK_SEND
#define SPDM_CHUNK_SEND 0x85
#endif

#ifndef SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK
#define SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK 0x01
#endif

#ifndef LIBSPDM_MAX_SPDM_MSG_SIZE
#define LIBSPDM_MAX_SPDM_MSG_SIZE 0x2200
#endif

#ifndef LIBSPDM_MSG_LOG_MODE_ENABLE
#define LIBSPDM_MSG_LOG_MODE_ENABLE 1
#endif

/* ---- static one-time initialised responder context ---- */

static libspdm_context_t *g_context = NULL;
static void *g_scratch = NULL;
static uint8_t *g_msg_log_buffer = NULL;
#define MSG_LOG_BUF_SIZE 64  /* intentionally small so truncation branch hits */

static void init_once(void)
{
    if (g_context != NULL) {
        return;
    }

    size_t ctx_size = libspdm_get_context_size();
    g_context = (libspdm_context_t *)malloc(ctx_size);
    if (g_context == NULL) {
        return;
    }
    memset(g_context, 0, ctx_size);

    if (libspdm_init_context(g_context) != LIBSPDM_STATUS_SUCCESS) {
        free(g_context);
        g_context = NULL;
        return;
    }

    /* Provide a scratch buffer, needed by the chunk-send reassembly path. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_context);
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        memset(g_scratch, 0, scratch_size);
        libspdm_set_scratch_buffer(g_context, g_scratch, scratch_size);
    }

    g_msg_log_buffer = (uint8_t *)malloc(MSG_LOG_BUF_SIZE);
}

/* ---- per-input ---- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a chunk-send header (12 bytes) + 4-byte large_message_size. */
    if (size < 16) {
        return 0;
    }

    init_once();
    if (g_context == NULL) {
        return 0;
    }

    /* --- Configure connection to pass the responder gates. --- */

    /* Version gate: connection version must be >= 1.2, and must match the
     * request header's spdm_version. */
    g_context->connection_info.version = SPDM_MESSAGE_VERSION_12 << 8;

    /* Must be at or past AFTER_CAPABILITIES. */
    g_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    /* Responder must be in a normal (or encap) response state. */
    g_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Advertise CHUNK capability on both sides so the flag check passes. */
    g_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    g_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;

    /* No concurrent chunk-get in progress; fresh send state. */
    g_context->chunk_context.get.chunk_in_use = false;
    g_context->chunk_context.send.chunk_in_use = false;
    g_context->chunk_context.send.chunk_seq_no = 0;
    g_context->chunk_context.send.chunk_bytes_transferred = 0;

    /* --- Carve the controlling fields explicitly from the fuzz bytes. ---
     *
     * The request buffer layout (first chunk) is:
     *   [0..11]  spdm_chunk_send_request_t header (12 bytes on >=1.2)
     *   [12..15] large_message_size (uint32)
     *   [16..]   chunk payload (chunk_size bytes)
     *
     * We splice the fixed header bytes that steer the branch, then let the
     * fuzzer own chunk_size / large_message_size / the remaining payload.
     *
     * We hand the responder a request_size derived from the declared
     * chunk_size (mirroring the vulnerable driver's trusted-length flaw),
     * so that chunk_size can describe more bytes than are actually readable.
     */

    /* Make a private, exactly-sized copy of the incoming request so ASAN can
     * catch a source over-read precisely at its tail. */
    uint8_t *req = (uint8_t *)malloc(size);
    if (req == NULL) {
        return 0;
    }
    memcpy(req, data, size);

    /* Force the header into the first-chunk CHUNK_SEND dialect while leaving
     * the controlling fields (chunk_size at bytes 8..9, large_message_size at
     * bytes 12..15, seq_no at bytes 2..3, param1 at byte 4) fuzzer-owned. */
    req[0] = SPDM_MESSAGE_VERSION_12;   /* header.spdm_version */
    req[1] = SPDM_CHUNK_SEND;           /* header.request_response_code */
    /* req[2] = param1 (LAST_CHUNK attr) -- leave fuzzer-owned */
    /* req[3] = param2 -- leave fuzzer-owned */
    /* bytes 4..7 = chunk_seq_no / reserved -- leave fuzzer-owned */
    /* bytes 8..11 = chunk_size (uint32) -- leave fuzzer-owned */
    /* bytes 12..15 = large_message_size (uint32) -- leave fuzzer-owned */

    /* The chunk header is spdm_message_header(4) + param?/reserved; the code
     * treats the uint32 immediately after the 12-byte struct as
     * large_message_size, and chunk data follows it. chunk_size lives inside
     * the struct. Read it from offset 8 (little-endian) as the library does. */
    uint32_t chunk_size = (uint32_t)req[8] | ((uint32_t)req[9] << 8) |
                          ((uint32_t)req[10] << 16) | ((uint32_t)req[11] << 24);

    /* request_size derived from the DECLARED chunk_size (the trusted-length
     * flaw): hdr(12) + 4 + chunk_size. Give the fuzzer the whole range; do
     * not clamp chunk_size to what is actually present. */
    size_t hdr_and_len = 12 + sizeof(uint32_t);
    size_t request_size = hdr_and_len + (size_t)chunk_size;

    /* data_transfer_size / max_spdm_msg_size gates: set generously from the
     * declared sizes so the first-chunk checks pass and the copy proceeds. */
    g_context->local_context.capability.data_transfer_size =
        (uint32_t)(request_size > 0 ? request_size : hdr_and_len);
    g_context->local_context.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* --- Open the NEW ROUTE: enable message logging so the reassembled
     * large message is copied into a small msg_log buffer via
     * libspdm_append_msg_log (H6). Use the public context-data API. --- */
    if (g_msg_log_buffer != NULL) {
        libspdm_data_parameter_t parameter;

        /* Point the context's msg_log at a deliberately small buffer, so the
         * truncation branch (buffer_size + message_size > max_buffer_size)
         * is exercised and copies max_buffer_size - buffer_size bytes from a
         * source that may be shorter. */
        memset(g_msg_log_buffer, 0, MSG_LOG_BUF_SIZE);
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;

        /* Register the small buffer via the public set_data API. */
        (void)libspdm_set_data(g_context,
                               LIBSPDM_DATA_MSG_LOG_MODE,
                               &parameter,
                               g_msg_log_buffer, MSG_LOG_BUF_SIZE);

        /* Enable the mode directly on the context fields too, so logging is
         * active regardless of exactly how set_data interprets its args. */
        g_context->msg_log.buffer = g_msg_log_buffer;
        g_context->msg_log.max_buffer_size = MSG_LOG_BUF_SIZE;
        g_context->msg_log.buffer_size = 0;
        g_context->msg_log.mode = LIBSPDM_MSG_LOG_MODE_ENABLE;
        g_context->msg_log.status = 0;
    }

    /* --- Anchored call: drive the CHUNK_SEND request into the responder. --- */
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    (void)libspdm_get_response_chunk_send(
        g_context,
        request_size, req,
        &response_size, response);

    /* --- Oracle: the msg_log buffer must never report more bytes logged than
     * its own capacity. Any correct append_msg_log keeps
     * buffer_size <= max_buffer_size. A fix that suppressed the symptom but
     * left the truncation arithmetic wrong would violate this. --- */
    if (g_context->msg_log.buffer != NULL &&
        g_context->msg_log.buffer_size > g_context->msg_log.max_buffer_size) {
        fprintf(stderr,
                "[oracle:msg_log_overflow] buffer_size=%zu > max_buffer_size=%zu\n",
                (size_t)g_context->msg_log.buffer_size,
                (size_t)g_context->msg_log.max_buffer_size);
        abort();
    }

    /* Reset logging so the next iteration starts clean; the library still
     * owns g_msg_log_buffer, so do not free it here. */
    g_context->msg_log.mode = 0;
    g_context->msg_log.buffer_size = 0;
    g_context->msg_log.status = 0;

    free(req);
    return 0;
}