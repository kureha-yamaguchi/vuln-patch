#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "industry_standard/spdm.h"

/* ---- minimal local context construction via public API ---- */

static void *g_context = NULL;
static void *g_scratch = NULL;

static void *setup_context(void)
{
    size_t ctx_size = libspdm_get_context_size();
    void *context = malloc(ctx_size);
    if (context == NULL) {
        return NULL;
    }
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(context))) {
        free(context);
        return NULL;
    }
    return context;
}

static void configure_context(void *context)
{
    libspdm_data_parameter_t parameter;
    uint8_t u8;
    uint16_t u16;
    uint32_t u32;

    /* connection version 1.2 */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    u16 = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_set_data(context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &u16, sizeof(u16));

    /* responder CHUNK_CAP */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, sizeof(u32));

    /* requester (connection) CHUNK_CAP */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    u32 = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    libspdm_set_data(context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, sizeof(u32));

    /* data transfer / max msg size, local */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &u32, sizeof(u32));
    u32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &u32, sizeof(u32));

    (void)u8;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* header(12) + large_message_size(4) + >=1 payload byte in record0 */
    const size_t hdr = sizeof(spdm_chunk_send_request_t); /* 12 */
    if (size < hdr + sizeof(uint32_t) + 1) {
        return 0;
    }

    void *context = setup_context();
    if (context == NULL) {
        return 0;
    }

    configure_context(context);

    /* scratch buffer required by chunk reassembly */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(context);
    if (scratch_size == 0) {
        free(context);
        return 0;
    }
    void *scratch = malloc(scratch_size);
    if (scratch == NULL) {
        free(context);
        return 0;
    }
    libspdm_set_scratch_buffer(context, scratch, scratch_size);

    /* AFTER_CAPABILITIES so the handler passes the state gate */
    libspdm_set_connection_state(
        (libspdm_context_t *)context,
        LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);

    /*
     * Carve parameters from the fuzz input.
     *
     * Record0 layout (consumed to set chunk_in_use):
     *   spdm_chunk_send_request_t header (12 bytes)
     *   large_message_size (uint32 LE)
     *   chunk payload (chunk_size0 bytes)
     *
     * Record1 layout (the H1 non-first branch):
     *   spdm_chunk_send_request_t header (12 bytes), seq_no=1
     *   chunk payload (chunk_size1 bytes)  -- chunk_size1 over-read source
     *
     * The fuzzer owns chunk_size0, large_message_size, chunk_size1 and the
     * payload bytes. We DO NOT clamp chunk_size1 to the remaining bytes:
     * that unvalidated source length is exactly the H1 over-read.
     */

    /* The first 'size' bytes are the raw transport-stripped request stream.
     * We construct an in-memory record0 using those bytes but force the
     * fields that make the branch reachable. */

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    libspdm_return_t status;

    /* ---- Record 0: valid first chunk, seq_no 0 ---- */
    /* Build it in a fresh buffer so we control header + sizes, but splice
     * fuzz bytes into large_message_size and payload. */
    uint32_t large_message_size;
    memcpy(&large_message_size, data + hdr, sizeof(uint32_t));

    /* keep record0 modest so it is actually backed by the input */
    size_t avail0 = size - hdr - sizeof(uint32_t);
    uint32_t chunk_size0 = (uint32_t)(avail0 > 32 ? 32 : avail0);
    if (chunk_size0 == 0) {
        chunk_size0 = 1;
    }

    size_t rec0_size = hdr + sizeof(uint32_t) + chunk_size0;
    uint8_t *rec0 = (uint8_t *)malloc(rec0_size);
    if (rec0 == NULL) {
        free(scratch);
        free(context);
        return 0;
    }
    spdm_chunk_send_request_t *req0 = (spdm_chunk_send_request_t *)rec0;
    memset(req0, 0, hdr);
    req0->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req0->header.request_response_code = SPDM_CHUNK_SEND;
    req0->header.param1 = 0;              /* not LAST_CHUNK */
    req0->header.param2 = (uint8_t)(data[0] ^ 0x5a); /* chunk handle, fuzzed */
    req0->chunk_seq_no = 0;
    req0->chunk_size = (uint16_t)chunk_size0;
    /* large_message_size field */
    memcpy(rec0 + hdr, &large_message_size, sizeof(uint32_t));
    /* payload from fuzz bytes */
    memcpy(rec0 + hdr + sizeof(uint32_t), data + hdr + sizeof(uint32_t),
           chunk_size0);

    /* must satisfy request_size <= data_transfer_size for first-chunk gate;
     * set data_transfer_size to accommodate record0 exactly. */
    {
        libspdm_data_parameter_t parameter;
        uint32_t u32;
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        u32 = (uint32_t)rec0_size;
        if (u32 < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1) {
            u32 = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1;
        }
        libspdm_set_data(context,
                         LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                         &parameter, &u32, sizeof(u32));
        /* ensure large_message_size <= max_spdm_msg_size so first chunk is
         * accepted; otherwise the handler errors before chunk_in_use is set. */
        u32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
        libspdm_set_data(context,
                         LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                         &parameter, &u32, sizeof(u32));
    }

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        (libspdm_context_t *)context,
        rec0_size, rec0, &response_size, response);

    free(rec0);

    if (status != LIBSPDM_STATUS_SUCCESS) {
        /* first chunk rejected: chunk_in_use not set, H1 branch unreachable */
        free(scratch);
        free(context);
        return 0;
    }

    /* ---- Record 1: non-first chunk (seq_no 1) — the H1 site ---- */
    /*
     * This is where the over-read lives. We take chunk_size1 directly from
     * fuzz bytes and build request_size = hdr + chunk_size1, as the driver
     * does, but we back the buffer with FEWER bytes than chunk_size1 claims
     * (we only copy what the input really has). The handler copies
     * chunk_size1 bytes from (req1 + 1) into scratch at chunk_bytes_transferred
     * guarded only by request_size - hdr, which equals chunk_size1 — so the
     * source read runs past the real allocation. We also leave
     * chunk_bytes_transferred + chunk_size1 vs large_message_size unchecked.
     */
    uint32_t chunk_size1;
    {
        /* derive chunk_size1 from fuzz bytes 2..3 (little endian 16-bit),
         * deliberately NOT clamped to remaining input. */
        uint16_t cs;
        memcpy(&cs, data + 1, sizeof(uint16_t));
        chunk_size1 = cs;
        if (chunk_size1 == 0) {
            chunk_size1 = 1;
        }
    }

    size_t req1_size = hdr + chunk_size1;

    /* Only allocate what the fuzz input actually provides as payload, so the
     * declared chunk_size1 can exceed the real backing -> source over-read. */
    size_t real_payload = size - hdr; /* reuse tail of input as payload */
    size_t backing = hdr + real_payload;
    if (backing < hdr + 1) {
        backing = hdr + 1;
    }
    uint8_t *rec1 = (uint8_t *)malloc(backing);
    if (rec1 == NULL) {
        free(scratch);
        free(context);
        return 0;
    }
    spdm_chunk_send_request_t *req1 = (spdm_chunk_send_request_t *)rec1;
    memset(req1, 0, hdr);
    req1->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req1->header.request_response_code = SPDM_CHUNK_SEND;
    /* fuzzer owns LAST_CHUNK attribute bit */
    req1->header.param1 = (uint8_t)(data[hdr] & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK);
    req1->header.param2 = (uint8_t)(data[0] ^ 0x5a); /* same chunk handle */
    req1->chunk_seq_no = 1;                 /* non-first branch */
    req1->chunk_size = (uint16_t)chunk_size1;
    /* splice in whatever real payload bytes exist */
    memcpy(rec1 + hdr, data + hdr, backing - hdr);

    /* The driver sets data_transfer_size from chunk_size, mirror that so
     * the request_size vs data_transfer_size gate passes and we reach the
     * copy_mem with request_size derived from the (too-large) chunk_size1. */
    {
        libspdm_data_parameter_t parameter;
        uint32_t u32;
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        u32 = (uint32_t)req1_size;
        libspdm_set_data(context,
                         LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                         &parameter, &u32, sizeof(u32));
    }

    response_size = sizeof(response);
    /* request_size claims hdr + chunk_size1, larger than 'backing' -> the
     * handler reads chunk_size1 bytes starting at (req1 + 1), over-running
     * the real allocation: the H1 source over-read. */
    status = libspdm_get_response_chunk_send(
        (libspdm_context_t *)context,
        req1_size, rec1, &response_size, response);

    free(rec1);
    free(scratch);
    free(context);

    (void)g_context;
    (void)g_scratch;
    return 0;
}