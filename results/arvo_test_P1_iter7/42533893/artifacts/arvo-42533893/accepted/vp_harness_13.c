#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "industry_standard/spdm.h"

/* Forward decls for internal functions in the reachable region that are not
 * part of the public consumer header set but are compiled into the library. */
extern bool libspdm_is_capabilities_flag_supported(
    const void *spdm_context, bool is_requester,
    uint32_t requester_capabilities_flag, uint32_t responder_capabilities_flag);

/* libspdm_append_message_a is a project function we want to route through. */
extern libspdm_return_t libspdm_append_message_a(
    void *spdm_context, const void *message, size_t message_size);

/* -------------------------------------------------------------------------- */

#define HARNESS_MAX_MSG_SIZE 0x1200
#define HARNESS_SCRATCH_SIZE 0x4000

static void *g_context;
static uint8_t *g_scratch;
static int g_init_done;

static void harness_setup_once(void)
{
    size_t context_size;
    size_t scratch_size;

    if (g_init_done) {
        return;
    }
    g_init_done = 1;

    context_size = libspdm_get_context_size();
    g_context = malloc(context_size);
    if (g_context == NULL) {
        return;
    }
    memset(g_context, 0, context_size);
    libspdm_init_context(g_context);
}

/* Fully (re)initialise the context for one fuzz iteration so state does not
 * leak between runs; chunk reassembly state in particular must be clean. */
static int harness_reset_context(uint32_t data_transfer_size,
                                 uint32_t max_spdm_msg_size)
{
    libspdm_data_parameter_t parameter;
    libspdm_return_t status;
    uint32_t caps;
    uint8_t version;
    uint8_t ct;
    size_t scratch_size;

    harness_setup_once();
    if (g_context == NULL) {
        return -1;
    }

    /* Re-init clears chunk_context and all managed buffers. */
    libspdm_init_context(g_context);

    /* Scratch buffer required by the chunk-send reassembly path. */
    if (g_scratch == NULL) {
        g_scratch = malloc(HARNESS_SCRATCH_SIZE);
        if (g_scratch == NULL) {
            return -1;
        }
    }
    memset(g_scratch, 0, HARNESS_SCRATCH_SIZE);

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;

    /* Negotiate connection version 1.2 -> required to pass the version gate. */
    version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    status = libspdm_set_data(g_context, LIBSPDM_DATA_SPDM_VERSION,
                              &parameter, &version, sizeof(version));
    (void)status;

    /* Responder capabilities: advertise CHUNK_CAP. */
    caps = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(g_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                     &parameter, &caps, sizeof(caps));

    ct = 0;
    libspdm_set_data(g_context, LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
                     &parameter, &ct, sizeof(ct));

    /* data_transfer_size and max_spdm_msg_size are the trusted-length knobs:
     * fuzzer owns them so we do NOT clamp to "safe" values. */
    libspdm_set_data(g_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &data_transfer_size,
                     sizeof(data_transfer_size));
    libspdm_set_data(g_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &max_spdm_msg_size,
                     sizeof(max_spdm_msg_size));

    /* Attach scratch buffer for large-message reassembly. */
    libspdm_set_scratch_buffer(g_context, g_scratch, HARNESS_SCRATCH_SIZE);

    /* Must be AFTER_CAPABILITIES for the chunk handler to proceed. */
    libspdm_set_connection_state(g_context,
                                 LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);

    return 0;
}

/* -------------------------------------------------------------------------- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Layout of fuzz input (header carved explicitly so the fuzzer starts
     * inside the right dialect):
     *   [0..3]  data_transfer_size (LE u32)   - controls request_size guard
     *   [4..7]  max_spdm_msg_size   (LE u32)  - controls large_message cap
     *   [8..11] large_message_size  (LE u32)  - declared reassembled length
     *   [12..13] chunk_size for the single chunk (LE u16)
     *   [14..]   payload bytes (become the chunk body -> large message)
     *
     * We emit a single-chunk CHUNK_SEND request whose LAST_CHUNK attribute
     * is set so the whole large message is reassembled and then appended to
     * the transcript (message_a) via libspdm_append_message_a ->
     * libspdm_append_managed_buffer.  The body begins with a transcript-
     * recorded opcode (GET_CAPABILITIES) so it is a plausible large request.
     */
    const size_t header_fields = 14;
    if (size < header_fields) {
        return 0;
    }

    uint32_t data_transfer_size =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t max_spdm_msg_size =
        (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
        ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t large_message_size =
        (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
        ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
    uint16_t chunk_size =
        (uint16_t)data[12] | ((uint16_t)data[13] << 8);

    const uint8_t *payload = data + header_fields;
    size_t payload_avail = size - header_fields;

    if (harness_reset_context(data_transfer_size, max_spdm_msg_size) != 0) {
        return 0;
    }

    /* Build the single-chunk CHUNK_SEND request container.
     *   spdm_chunk_send_request_t header
     *   + uint32 large_message_size
     *   + chunk body (chunk_size bytes, LAST_CHUNK)
     *
     * We size the actual allocation from the available payload (NOT from the
     * fuzzer-declared chunk_size), and we hand the handler a request_size
     * that honestly covers what we allocated.  The interesting divergence is
     * that chunk_size / large_message_size are fuzzer-controlled and may
     * disagree with the real body length, which is exactly the trusted-length
     * assumption H5 is about.  We deliberately do not clamp them. */

    size_t hdr_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);

    /* Body bytes we will actually place into the buffer. */
    size_t body_len = payload_avail;
    if (body_len == 0) {
        return 0;
    }

    size_t req_alloc = hdr_size + body_len;
    uint8_t *request = (uint8_t *)malloc(req_alloc);
    if (request == NULL) {
        return 0;
    }
    memset(request, 0, req_alloc);

    spdm_chunk_send_request_t *chunk_req =
        (spdm_chunk_send_request_t *)request;

    chunk_req->header.spdm_version =
        (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT) &
        SPDM_MESSAGE_VERSION_12 ? SPDM_MESSAGE_VERSION_12
                                : SPDM_MESSAGE_VERSION_12;
    chunk_req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_req->header.request_response_code = SPDM_CHUNK_SEND;
    /* First chunk AND last chunk -> single-chunk transfer that reassembles
     * and dispatches immediately. */
    chunk_req->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
    chunk_req->header.param2 = 0;        /* chunk_send_seq_no / handle */
    chunk_req->chunk_seq_no = 0;         /* first chunk */
    chunk_req->chunk_size = chunk_size;  /* fuzzer-owned: may exceed body */

    /* large_message_size field sits right after the header. */
    uint32_t *lms = (uint32_t *)(chunk_req + 1);
    *lms = large_message_size;           /* fuzzer-owned */

    /* chunk body: start with a transcript-recorded opcode (GET_CAPABILITIES)
     * then fuzz bytes, so the reassembled message is a plausible request. */
    uint8_t *body = (uint8_t *)(lms + 1);
    if (body_len >= 4) {
        body[0] = SPDM_MESSAGE_VERSION_12;
        body[1] = SPDM_GET_CAPABILITIES;
        body[2] = 0;
        body[3] = 0;
        if (body_len > 4) {
            memcpy(body + 4, payload + 4, body_len - 4);
        }
    } else {
        memcpy(body, payload, body_len);
    }

    /* request_size honestly reflects the allocation. */
    size_t request_size = req_alloc;

    uint8_t response[HARNESS_MAX_MSG_SIZE];
    size_t response_size = sizeof(response);

    /* Primary anchored call: drive CHUNK_SEND reassembly + transcript append. */
    libspdm_return_t status = libspdm_get_response_chunk_send(
        g_context, request_size, request,
        &response_size, response);
    (void)status;

    /* Secondary route into H5: directly append the reassembled-style large
     * message to the transcript (message_a) with a fuzzer-controlled length.
     * This exercises libspdm_append_managed_buffer with a buffer_size that
     * may exceed the readable bytes at 'body' -- the same trusted-length
     * assumption, via a different public entry point than the anchor.
     *
     * We pass large_message_size as the claimed length while the real
     * readable region is body_len, so a mismatch stresses the copy_mem
     * source side exactly as H5 describes. */
    {
        /* Clear any state from the chunk call so the append is clean. */
        libspdm_data_parameter_t parameter;
        memset(&parameter, 0, sizeof(parameter));

        /* buffer_size = fuzzer value, source = allocated body of body_len */
        libspdm_return_t a_status =
            libspdm_append_message_a(g_context, body, (size_t)large_message_size);
        (void)a_status;
    }

    free(request);
    return 0;
}