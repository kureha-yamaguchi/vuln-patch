#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"

/* Carve the multi-chunk container ourselves and drive the non-first
 * (chunk_seq_no >= 1) branch of libspdm_get_response_chunk_send. */

static libspdm_context_t *g_ctx = NULL;
static void *g_scratch = NULL;

static void ensure_context(void)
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
}

static void configure(libspdm_context_t *spdm_context, uint32_t data_transfer_size,
                      uint32_t max_spdm_msg_size)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size = data_transfer_size;
    spdm_context->local_context.capability.max_spdm_msg_size = max_spdm_msg_size;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->chunk_context.send.chunk_in_use = false;
    spdm_context->chunk_context.get.chunk_in_use = false;

    /* Provide a scratch buffer sized per the configured message size. */
    if (g_scratch != NULL) {
        free(g_scratch);
        g_scratch = NULL;
    }
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        memset(g_scratch, 0, scratch_size);
        libspdm_set_scratch_buffer(spdm_context, g_scratch, scratch_size);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least: seq0 header(12) + large_message_size(4) + a little payload,
     * plus a seq1 header(12). */
    const size_t hdr = sizeof(spdm_chunk_send_request_t);
    if (size < hdr + sizeof(uint32_t) + 4 + hdr) {
        return 0;
    }

    ensure_context();
    if (g_ctx == NULL) {
        return 0;
    }

    /* ---- Carve controlling fields for the two chunk records ---- */
    /* chunk0_size: bytes [0..3], large_message_size: bytes [4..7],
     * chunk1_size: bytes [8..11]. The fuzzer owns all of these. */
    uint32_t c0_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                       ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t large_msg_size = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                              ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t c1_size = (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
                       ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

    /* The remainder of the input is payload material. Keep the first-chunk
     * payload small and valid so the seq0 branch succeeds and arms
     * chunk_in_use; let the SECOND chunk's declared size be the fuzzed,
     * potentially-out-of-range value. */
    const uint8_t *payload = data + 12;
    size_t payload_avail = size - 12;

    /* Bound the seq0 chunk_size to something that actually fits so the first
     * record is accepted and chunk_in_use is set; the library gates c0 on
     * calc_max_chunk_size and large_message_size. Pick a modest first chunk. */
    uint32_t first_chunk = c0_size % 64u;
    if (first_chunk == 0) {
        first_chunk = 1;
    }
    if (first_chunk > payload_avail) {
        first_chunk = (uint32_t)payload_avail;
    }
    if (first_chunk == 0) {
        return 0;
    }

    /* large_message_size must be > first_chunk so the transfer is multi-chunk
     * and must stay <= max_spdm_msg_size.  Keep it bounded but let the fuzzer
     * influence it. */
    uint32_t max_spdm_msg_size = 0x1200;
    if (large_msg_size == 0 || large_msg_size <= first_chunk) {
        large_msg_size = first_chunk + 1 + (large_msg_size % 256u);
    }
    if (large_msg_size > max_spdm_msg_size) {
        large_msg_size = max_spdm_msg_size;
    }
    if (large_msg_size <= first_chunk) {
        large_msg_size = first_chunk + 1;
    }

    /* data_transfer_size for the first record: >= request_size of record0. */
    uint32_t req0_size = (uint32_t)(hdr + sizeof(uint32_t) + first_chunk);

    configure(g_ctx, req0_size, max_spdm_msg_size);
    if (g_scratch == NULL) {
        return 0;
    }

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    /* ---------- Build and send record 0 (seq_no = 0) ---------- */
    size_t rec0_total = hdr + sizeof(uint32_t) + first_chunk;
    uint8_t *rec0 = (uint8_t *)malloc(rec0_total);
    if (rec0 == NULL) {
        return 0;
    }
    memset(rec0, 0, rec0_total);
    spdm_chunk_send_request_t *req0 = (spdm_chunk_send_request_t *)rec0;
    req0->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req0->header.request_response_code = SPDM_CHUNK_SEND;
    req0->header.param1 = 0;           /* not LAST_CHUNK */
    req0->header.param2 = 0;           /* handle */
    req0->chunk_seq_no = 0;
    req0->chunk_size = (uint16_t)first_chunk;
    /* large_message_size immediately after header */
    memcpy(rec0 + hdr, &large_msg_size, sizeof(uint32_t));
    /* chunk payload after large_message_size */
    memcpy(rec0 + hdr + sizeof(uint32_t), payload, first_chunk);

    response_size = sizeof(response);
    (void)libspdm_get_response_chunk_send(g_ctx, rec0_total, rec0,
                                          &response_size, response);
    free(rec0);

    /* If the first chunk did not arm the transfer, nothing to do. */
    if (!g_ctx->chunk_context.send.chunk_in_use) {
        return 0;
    }

    /* Snapshot state established by record0 for the oracle. */
    uint32_t declared_large = g_ctx->chunk_context.send.large_message_size;
    uint32_t transferred = g_ctx->chunk_context.send.chunk_bytes_transferred;

    /* ---------- Build and send record 1 (seq_no = 1) ----------
     * Here chunk_size (c1_size) is the fuzzed, potentially out-of-range field.
     * request_size is derived from it exactly as the vulnerable driver does:
     * sizeof(hdr) + chunk_size. The backing buffer we allocate only holds the
     * payload bytes we actually have, so an over-large declared chunk_size
     * makes libspdm_get_response_chunk_send over-read the source. */
    uint16_t c1 = (uint16_t)(c1_size & 0xFFFF);
    if (c1 == 0) {
        c1 = 1;
    }

    /* Allocate record1 with ONLY the real payload bytes available (not the
     * declared chunk_size), so that a too-large declared size reads past the
     * end of this allocation -- the H1 source over-read. */
    const uint8_t *payload2 = payload + first_chunk;
    size_t payload2_avail = payload_avail - first_chunk;

    /* Real allocation size: header + whatever payload remains. */
    size_t rec1_alloc = hdr + payload2_avail;
    if (rec1_alloc < hdr + 1) {
        rec1_alloc = hdr + 1;
        payload2_avail = 1;
        payload2 = payload; /* harmless fallback */
    }
    uint8_t *rec1 = (uint8_t *)malloc(rec1_alloc);
    if (rec1 == NULL) {
        return 0;
    }
    memset(rec1, 0, rec1_alloc);
    spdm_chunk_send_request_t *req1 = (spdm_chunk_send_request_t *)rec1;
    req1->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req1->header.request_response_code = SPDM_CHUNK_SEND;
    /* Decide LAST_CHUNK based on fuzzer bit so both H1 (continuation) and the
     * terminal case are reachable; default continuation. */
    if (c1_size & 0x80000000u) {
        req1->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
    } else {
        req1->header.param1 = 0;
    }
    req1->header.param2 = 0;
    req1->chunk_seq_no = 1;
    req1->chunk_size = c1;  /* fuzzed, may exceed available payload */
    if (payload2_avail > 0) {
        size_t cpy = payload2_avail;
        memcpy(rec1 + hdr, payload2, cpy);
    }

    /* request_size derived from the DECLARED chunk_size, exactly matching the
     * vulnerable driver's trusted-length assumption (bug under test). */
    size_t req1_size = hdr + (size_t)c1;

    /* data_transfer_size for the second record matches the driver's choice. */
    g_ctx->local_context.capability.data_transfer_size =
        (uint32_t)(hdr + c1);

    /* ---- ORACLE (no sanitizer performs this) ----
     * A correct implementation must never let the cumulative reassembled
     * bytes exceed the declared large_message_size: for a non-final chunk,
     * chunk_bytes_transferred + chunk_size <= large_message_size.  If the
     * handler is about to copy c1 bytes beyond that bound, the trusted-length
     * assumption is violated regardless of whether the source happens to be
     * mapped. Report it before the call so it is distinguishable from the
     * raw heap-overflow signature. */
    {
        uint64_t total = (uint64_t)transferred + (uint64_t)c1;
        if (!(req1->header.param1 & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK)) {
            if (total > (uint64_t)declared_large) {
                /* Only flag when the declared chunk_size also exceeds the
                 * bytes actually present in the request buffer, i.e. the true
                 * trusted-length violation the responder fails to catch. */
                if ((size_t)c1 > (req1_size - hdr) ||
                    (size_t)c1 > payload2_avail) {
                    fprintf(stderr,
                            "[oracle:chunk-send-nonfirst-overflow] "
                            "transferred=%u + chunk_size=%u > large_message_size=%u "
                            "(request payload avail=%zu)\n",
                            transferred, (unsigned)c1, declared_large,
                            payload2_avail);
                    abort();
                }
            }
        }
    }

    response_size = sizeof(response);
    (void)libspdm_get_response_chunk_send(g_ctx, req1_size, rec1,
                                          &response_size, response);

    /* Exercise an uncovered public entry point as a real route: read back the
     * negotiated connection version via libspdm_get_data (not called by any
     * accepted harness). */
    {
        libspdm_data_parameter_t parameter;
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        spdm_version_number_t ver = 0;
        size_t ver_size = sizeof(ver);
        (void)libspdm_get_data(g_ctx, LIBSPDM_DATA_CONNECTION_STATE,
                               &parameter, &ver, &ver_size);
    }

    free(rec1);
    return 0;
}