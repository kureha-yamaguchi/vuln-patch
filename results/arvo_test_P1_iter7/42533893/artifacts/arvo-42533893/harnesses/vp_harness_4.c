#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"

/* Carve-driven harness for H5: libspdm_append_managed_buffer reached via the
 * CHUNK_SEND transcript-append path. We build the context ourselves through the
 * public API (a route none of the accepted chunk-send harnesses take: they go
 * via the unit-test group setup), negotiate CHUNK_CAP, push a connection state
 * past AFTER_CAPABILITIES, and then drive the chunk-send responder with a
 * fuzzer-owned multi-record stream whose embedded large message is a
 * transcript-recorded opcode (GET_CAPABILITIES / NEGOTIATE_ALGORITHMS). */

#ifndef SPDM_MESSAGE_VERSION_12
#define SPDM_MESSAGE_VERSION_12 0x12
#endif

static libspdm_context_t *g_context = NULL;
static void *g_scratch = NULL;

static void setup_context_once(void)
{
    if (g_context != NULL) {
        return;
    }

    size_t context_size = libspdm_get_context_size();
    void *ctx = malloc(context_size);
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, context_size);

    if (libspdm_init_context(ctx) != LIBSPDM_STATUS_SUCCESS) {
        free(ctx);
        return;
    }

    g_context = (libspdm_context_t *)ctx;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    setup_context_once();
    if (g_context == NULL) {
        return 0;
    }

    /* Minimum: need at least a chunk-send header + the large_message_size
     * field to even enter the first-chunk branch. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 4) {
        return 0;
    }

    libspdm_context_t *spdm_context = g_context;
    libspdm_data_parameter_t parameter;
    uint8_t u8;
    uint32_t u32;
    libspdm_return_t status;

    /* --- Negotiate the capabilities and version that gate the handler. --- */

    /* spdm_version so libspdm_get_connection_version() >= 1.2 */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    spdm_version_number_t ver = (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << 8);
    libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &ver, sizeof(ver));

    /* Responder CHUNK_CAP flag. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, sizeof(u32));

    /* Give ourselves a scratch buffer so the reassembly path has somewhere to
     * copy to (and so the large-message offset arithmetic is valid). */
    if (g_scratch == NULL) {
        size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
        if (scratch_size == 0) {
            scratch_size = 0x40000;
        }
        g_scratch = malloc(scratch_size);
        if (g_scratch == NULL) {
            return 0;
        }
        libspdm_set_scratch_buffer(spdm_context, g_scratch, scratch_size);
    }

    /* --- Carve the controlling fields from the fuzz input. ---
     * We take the first byte to choose a transcript-recorded opcode to embed
     * as the start of the large message, and derive the data_transfer_size /
     * max_spdm_msg_size from fuzz bytes so request_size is NOT the only guard
     * tied to chunk_size (we deliberately give libFuzzer the whole range). */

    u8 = data[0];
    uint32_t dts = ((uint32_t)data[1] | ((uint32_t)data[2] << 8));
    uint32_t mms = ((uint32_t)data[3] | ((uint32_t)data[4] << 8) |
                    ((uint32_t)data[5] << 16));

    if (dts == 0) {
        dts = 0x1000;
    }
    if (mms == 0) {
        mms = 0x10000;
    }

    /* These are the fields the root-cause brief names as "set by the harness
     * from chunk_size" — we instead feed them from fuzz bytes unclamped so the
     * fuzzer can break the implicit request_size==derived-from-chunk_size
     * invariant that makes the guard tautological. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &dts, sizeof(dts));
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &mms, sizeof(mms));

    /* Connection state past AFTER_CAPABILITIES so the handler proceeds. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    u32 = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CONNECTION_STATE, &parameter,
                     &u32, sizeof(u32));

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->chunk_context.send.chunk_in_use = false;
    spdm_context->chunk_context.get.chunk_in_use = false;

    /* --- Build the CHUNK_SEND container around the fuzz payload. ---
     * The first chunk record: a well-formed header taking the first-chunk
     * branch, then the large_message_size, then the chunk body. We splice the
     * fuzz bytes into the body and set the body to begin with a transcript-
     * recorded opcode so a LAST_CHUNK completion drives append_message_a. */

    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;

    /* Compose the request buffer in the harness. */
    size_t req_cap = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                     payload_len + 8;
    uint8_t *req = (uint8_t *)malloc(req_cap);
    if (req == NULL) {
        return 0;
    }
    memset(req, 0, req_cap);

    spdm_chunk_send_request_t *hdr = (spdm_chunk_send_request_t *)req;
    hdr->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    hdr->header.request_response_code = SPDM_CHUNK_SEND;

    /* Fuzzer owns param1 LAST_CHUNK bit & chunk_seq_no via carved bytes. */
    hdr->header.param1 = (data[0] & 0x1); /* possibly LAST_CHUNK */
    hdr->header.param2 = 0;               /* chunk handle */
    hdr->chunk_seq_no = 0;                /* first chunk branch */

    /* chunk_size is THE controlled field (bytes 8..11 of the record). We feed
     * it straight from fuzz bytes without clamping to the actual body length,
     * which is exactly the trusted-length assumption H5 exercises. */
    uint16_t chunk_size = (uint16_t)(data[1] | ((uint16_t)data[2] << 8));
    hdr->chunk_size = chunk_size;

    /* large_message_size right after the first header. */
    uint32_t *lms = (uint32_t *)(hdr + 1);
    *lms = (uint32_t)(data[3] | ((uint32_t)data[4] << 8) |
                      ((uint32_t)data[5] << 16));

    /* Body: begins with a transcript-recorded opcode so the reassembled
     * message is appended to message_a/b/c via append_managed_buffer. */
    uint8_t *body = (uint8_t *)lms + sizeof(uint32_t);
    switch (u8 & 0x3) {
    case 0:
        body[0] = SPDM_MESSAGE_VERSION_12;
        body[1] = SPDM_GET_CAPABILITIES;
        break;
    case 1:
        body[0] = SPDM_MESSAGE_VERSION_12;
        body[1] = SPDM_NEGOTIATE_ALGORITHMS;
        break;
    case 2:
        body[0] = SPDM_MESSAGE_VERSION_12;
        body[1] = SPDM_GET_VERSION;
        break;
    default:
        /* let the fuzzer control the opcode fully */
        if (payload_len >= 2) {
            body[0] = payload[0];
            body[1] = payload[1];
        }
        break;
    }
    /* Splice remaining fuzz bytes into the body after the opcode marker. */
    if (payload_len > 2) {
        memcpy(body + 2, payload + 2, payload_len - 2);
    }

    /* request_size derived the way the (buggy) reference driver derives it,
     * i.e. from chunk_size — this is the crux: the handler's internal
     * chunk_size <= request_size - hdr guard is tautological under this. */
    size_t request_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                          (size_t)chunk_size;

    /* ---- Oracle: a relation any correct implementation must respect. ----
     * The bytes actually present in `req` for the chunk body is:
     *   body_present = req_cap - (body - req)
     * The handler is about to treat `chunk_size` bytes at `body` as readable.
     * If chunk_size exceeds what we actually allocated/wrote, a correct
     * implementation must reject the request rather than copy_mem over the
     * end. We flag the pre-condition so a fix that merely re-derives bounds
     * from request_size (not from real bytes) is caught. */
    size_t body_present = req_cap - (size_t)(body - req);
    int oracle_overread_possible = ((size_t)chunk_size > body_present);

    size_t response_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    uint8_t *response = (uint8_t *)malloc(response_size);
    if (response == NULL) {
        free(req);
        return 0;
    }

    /* Anchored call into the touched region. On the vulnerable build this
     * reproduces the over-read; on the fixed build execution continues and the
     * transcript-append route (append_managed_buffer) is exercised with the
     * fuzzer-controlled large message. */
    status = libspdm_get_response_chunk_send(
        spdm_context, request_size, req, &response_size, response);

    /* ---- H5 direct sibling exercise: feed the reassembled large message size
     * to libspdm_append_managed_buffer with a trusted-length that may exceed
     * the real bytes, mirroring the transcript-append over-read. We use a
     * managed buffer the context already owns (message_a transcript). ---- */
    if (status == LIBSPDM_STATUS_SUCCESS) {
        /* The claimed large_message_size vs. what we really have in body. */
        uint32_t claimed = *lms;
        size_t real_bytes = (body_present < (size_t)chunk_size)
                            ? body_present : (size_t)chunk_size;

        /* Oracle: large_message_size must not exceed the sum of chunk_size
         * bytes across all chunks (here one chunk). A library that completed
         * SUCCESS while claimed > real_bytes has trusted a length past the
         * data — exactly the H5 root cause. */
        if (oracle_overread_possible && claimed > real_bytes) {
            fprintf(stderr,
                    "[oracle:chunk_trusted_length] "
                    "claimed large_message_size=%u > readable bytes=%zu "
                    "(chunk_size=%u, body_present=%zu) but handler returned "
                    "SUCCESS\n",
                    (unsigned)claimed, real_bytes,
                    (unsigned)chunk_size, body_present);
            abort();
        }

        /* Direct call into the parallel site with a genuinely-sized buffer so
         * we add the append_managed_buffer route under the fixed build too. */
        libspdm_reset_message_a(spdm_context);
        (void)libspdm_append_message_a(spdm_context, body, real_bytes);
    }

    free(response);
    free(req);
    return 0;
}