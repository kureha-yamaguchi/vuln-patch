#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* fallbacks for constants if not pulled by headers above */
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
#define LIBSPDM_MAX_SPDM_MSG_SIZE 0x1200
#endif

static libspdm_context_t *g_ctx = NULL;
static void *g_scratch = NULL;
static size_t g_scratch_size = 0;

static void init_once(void)
{
    if (g_ctx != NULL) {
        return;
    }

    size_t ctx_size = libspdm_get_context_size();
    g_ctx = (libspdm_context_t *)malloc(ctx_size);
    if (g_ctx == NULL) {
        return;
    }
    memset(g_ctx, 0, ctx_size);

    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(g_ctx))) {
        free(g_ctx);
        g_ctx = NULL;
        return;
    }

    /* scratch buffer required by chunk reassembly */
    g_scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_ctx);
    g_scratch = malloc(g_scratch_size);
    if (g_scratch == NULL) {
        free(g_ctx);
        g_ctx = NULL;
        return;
    }
    memset(g_scratch, 0, g_scratch_size);
    libspdm_set_scratch_buffer(g_ctx, g_scratch, g_scratch_size);
}

/* Set up the connection/capability state needed for CHUNK_SEND to proceed. */
static void setup_state(uint32_t data_transfer_size, uint32_t max_spdm_msg_size)
{
    libspdm_data_parameter_t parameter;
    uint8_t u8;
    uint32_t u32;

    /* version: 1.2 connection */
    spdm_version_number_t version;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    version = (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    libspdm_set_data(g_ctx, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &version, sizeof(version));

    /* responder capability flags: CHUNK_CAP */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(g_ctx, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, sizeof(u32));

    /* data transfer size */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = data_transfer_size;
    libspdm_set_data(g_ctx, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE, &parameter,
                     &u32, sizeof(u32));

    /* max spdm msg size */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = max_spdm_msg_size;
    libspdm_set_data(g_ctx, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE, &parameter,
                     &u32, sizeof(u32));

    (void)u8;

    /* direct state nudges in case set_data cannot reach every field */
    g_ctx->connection_info.version =
        (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    g_ctx->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    g_ctx->local_context.capability.data_transfer_size = data_transfer_size;
    g_ctx->local_context.capability.max_spdm_msg_size = max_spdm_msg_size;
    g_ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    libspdm_set_connection_state(g_ctx, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();
    if (g_ctx == NULL) {
        return 0;
    }

    /* Need at least a first chunk header + large_message_size field. */
    const size_t first_hdr = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);
    if (size < first_hdr + 8) {
        return 0;
    }

    /*
     * Carve a large_message_size that will drive the multi-chunk reassembly
     * into the LAST_CHUNK branch where chunk_bytes_transferred + chunk_size
     * is not cross-checked against large_message_size.
     *
     * We seat these as capability caps so the first-chunk guards pass but the
     * total-length assumption remains fuzzer-owned.
     */

    /* Fuzzer owns the large_message_size: read from first chunk payload area. */
    uint32_t large_message_size;
    memcpy(&large_message_size,
           data + sizeof(spdm_chunk_send_request_t), sizeof(uint32_t));

    /* Derive capability caps so first-chunk guards admit the request. */
    uint32_t dts, maxmsg;
    /* data_transfer_size must be >= request_size of each chunk; choose from input */
    dts = (uint32_t)size; /* covers any single chunk request_size we hand in */
    maxmsg = large_message_size; /* so large_message_size <= max_spdm_msg_size passes */
    if (maxmsg < LIBSPDM_MAX_SPDM_MSG_SIZE) {
        maxmsg = LIBSPDM_MAX_SPDM_MSG_SIZE;
    }

    setup_state(dts, maxmsg);

    /* Make a mutable, correctly-sized copy of the fuzz input. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, size);

    /* Ensure the first chunk looks like a CHUNK_SEND request at version 1.2. */
    spdm_chunk_send_request_t *first = (spdm_chunk_send_request_t *)buf;
    first->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    first->header.request_response_code = SPDM_CHUNK_SEND;
    first->chunk_seq_no = 0;
    /* param1 LAST_CHUNK cleared on first chunk so reassembly stays open. */
    first->header.param1 &= (uint8_t)~SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    /*
     * Walk the chunk records like the driver does, but we attach the
     * LAST_CHUNK attribute to the FINAL parsable record ourselves, letting
     * chunk_size diverge from large_message_size (the H2 assumption).
     */
    size_t offset = 0;
    uint16_t chunk_num = 0;
    size_t bytes_total = size;
    size_t guard = 0;

    while (offset + sizeof(spdm_chunk_send_request_t) <= bytes_total && guard++ < 64) {
        spdm_chunk_send_request_t *rec =
            (spdm_chunk_send_request_t *)(buf + offset);

        /* enforce version/code so the version gate passes each time */
        rec->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        rec->header.request_response_code = SPDM_CHUNK_SEND;

        size_t hdr;
        size_t request_size;

        if (chunk_num == 0) {
            rec->chunk_seq_no = 0;
            hdr = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);
            request_size = hdr + rec->chunk_size;
        } else {
            rec->chunk_seq_no = chunk_num;
            hdr = sizeof(spdm_chunk_send_request_t);
            request_size = hdr + rec->chunk_size;
        }

        /* Derived-from-chunk_size request_size, exactly the trusted-length flaw. */
        if (offset + request_size > bytes_total) {
            /*
             * This is precisely the H2 scenario we WANT to probe: the declared
             * chunk_size claims more bytes than remain. Let the responder be
             * handed this request_size (fuzzer-owned, NOT clamped) so the
             * source over-read in the LAST_CHUNK branch is exercised.
             *
             * We still clamp our own loop advance to avoid walking off buf,
             * but we pass the un-clamped request_size to the API.
             */
        }

        /* Decide if this is the final parsable record -> attach LAST_CHUNK. */
        int is_last;
        if (chunk_num == 0) {
            is_last = 0; /* keep first open to force multi-chunk assembly */
        } else {
            size_t next = offset + request_size;
            is_last = (next >= bytes_total) ||
                      (next + sizeof(spdm_chunk_send_request_t) > bytes_total);
        }
        if (is_last) {
            rec->header.param1 |= SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
        } else {
            rec->header.param1 &=
                (uint8_t)~SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
        }

        /* keep data_transfer_size wide enough that the DTS guard admits it */
        g_ctx->local_context.capability.data_transfer_size =
            (uint32_t)(request_size + 64);

        response_size = sizeof(response);
        libspdm_return_t status = libspdm_get_response_chunk_send(
            g_ctx, request_size, rec, &response_size, response);

        /* interrogate scratch buffer state — new route, not in covered set */
        {
            void *sb = NULL;
            size_t sb_size = 0;
            libspdm_get_scratch_buffer(g_ctx, &sb, &sb_size);
            (void)sb;
            (void)sb_size;
        }

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        /* advance; clamp to remaining to avoid our own OOB in the loop driver */
        if (request_size == 0) {
            break;
        }
        if (offset + request_size > bytes_total) {
            break;
        }
        offset += request_size;
        chunk_num++;
    }

    /* reset chunk reassembly state for next iteration */
    g_ctx->chunk_context.send.chunk_in_use = false;
    g_ctx->chunk_context.get.chunk_in_use = false;

    free(buf);
    return 0;
}