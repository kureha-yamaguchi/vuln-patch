#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "internal/libspdm_common_lib.h"

/* Public-ish prototypes that are declared in the libspdm headers above. */

#ifndef SPDM_MESSAGE_VERSION_12
#define SPDM_MESSAGE_VERSION_12 0x12
#endif
#ifndef SPDM_CHUNK_SEND
#define SPDM_CHUNK_SEND 0x85
#endif
#ifndef SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK
#define SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK 0x01
#endif

/* ---- one-time context setup ---------------------------------------- */

static libspdm_context_t *g_spdm_context = NULL;
static void *g_scratch = NULL;

static void setup_context(void)
{
    size_t context_size;
    void *context;
    size_t scratch_size;

    context_size = libspdm_get_context_size();
    context = malloc(context_size);
    if (context == NULL) {
        return;
    }
    if (libspdm_init_context(context) != LIBSPDM_STATUS_SUCCESS) {
        free(context);
        return;
    }

    g_spdm_context = (libspdm_context_t *)context;

    /* Negotiate version 1.2 so the chunk path is reachable. */
    g_spdm_context->connection_info.version = (SPDM_MESSAGE_VERSION_12 << 8);
    g_spdm_context->local_context.capability.spdm_version_count = 1;
    g_spdm_context->local_context.capability.spdm_version[0] =
        (SPDM_MESSAGE_VERSION_12 << 8);

    /* Advance connection state past AFTER_CAPABILITIES. */
    g_spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    /* Enable CHUNK capability on both sides. */
    g_spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    g_spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;

    g_spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Give the responder a scratch buffer so chunk reassembly has room. */
    scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_spdm_context);
    if (scratch_size == 0) {
        scratch_size = 0x20000;
    }
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        libspdm_set_scratch_buffer(g_spdm_context, g_scratch, scratch_size);
    }
}

/* ---- the harness --------------------------------------------------- */

/*
 * H2: multi-chunk CHUNK_SEND transfer terminated with LAST_CHUNK.
 *
 * We feed the whole (data,size) buffer as a sequence of chunk_send records,
 * exactly as the reference unit-test driver does. The crucial difference:
 * we let the fuzzer own every chunk_size, large_message_size and the
 * placement of the LAST_CHUNK attribute, and we derive data_transfer_size /
 * max_spdm_msg_size from the first chunk's declared fields rather than
 * clamping them to the real buffer. This exercises the non-first-chunk
 * reassembly copy and the LAST_CHUNK finalisation along a path the first
 * harness (first-chunk branch) does not.
 *
 * request_size is set the way the driver sets it (header + maybe +4 +
 * chunk_size), so a lying chunk_size makes request_size exceed the real
 * allocation -- the root cause.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        setup_context();
        initialized = 1;
    }
    if (g_spdm_context == NULL) {
        return 0;
    }

    /* Need at least one full chunk_send header to start. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1) {
        return 0;
    }

    /*
     * Copy the fuzz bytes into a tightly-sized heap buffer so ASAN red zones
     * sit immediately past the declared data -- a lying chunk_size then reads
     * off the end. This preserves the exact bytes-to-API mapping of the PoC.
     */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, size);

    /* Reset the send chunk state for a fresh transfer each input. */
    libspdm_chunk_info_t *send_info = &g_spdm_context->chunk_context.send;
    send_info->chunk_in_use = false;
    send_info->chunk_seq_no = 0;
    send_info->chunk_bytes_transferred = 0;
    send_info->large_message_size = 0;
    g_spdm_context->chunk_context.get.chunk_in_use = false;
    g_spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    size_t bytes_sent = 0;
    size_t bytes_total = size;
    uint16_t chunk_num = 0;
    uint8_t *request = buf;

    do {
        if ((bytes_sent + sizeof(spdm_chunk_send_request_t)) > bytes_total) {
            break;
        }

        spdm_chunk_send_request_t *chunk_send_request =
            (spdm_chunk_send_request_t *)request;

        /* Force the version gate to pass; fuzzer still owns everything else. */
        chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;

        size_t request_size;

        if (chunk_num == 0) {
            if ((bytes_sent + sizeof(spdm_chunk_send_request_t) +
                 sizeof(uint32_t)) > bytes_total) {
                break;
            }

            /* Driver-style request_size: header + 4 + chunk_size. */
            request_size = sizeof(spdm_chunk_send_request_t) +
                           sizeof(uint32_t) +
                           chunk_send_request->chunk_size;

            if (chunk_send_request->chunk_size == 0) {
                break;
            }

            /*
             * Derive the capability limits from the declared chunk_size /
             * large_message_size, NOT from the real buffer. This is the
             * trusted-length assumption under test: request_size becomes the
             * only guard inside libspdm_get_response_chunk_send.
             */
            uint32_t large_message_size =
                *(const uint32_t *)((uint8_t *)(chunk_send_request + 1));

            g_spdm_context->local_context.capability.data_transfer_size =
                (uint32_t)request_size;
            if (large_message_size == 0) {
                large_message_size = chunk_send_request->chunk_size * 4 + 0x100;
            }
            g_spdm_context->local_context.capability.max_spdm_msg_size =
                large_message_size + 0x1000;

            /* First chunk must declare seq 0 and not be LAST. */
            chunk_send_request->chunk_seq_no = 0;
            chunk_send_request->header.param1 = 0;
        } else {
            request_size = sizeof(spdm_chunk_send_request_t) +
                           chunk_send_request->chunk_size;

            if (chunk_send_request->chunk_size == 0) {
                break;
            }

            /* Keep sequence numbers monotonic so the non-first branch runs. */
            chunk_send_request->chunk_seq_no = chunk_num;

            g_spdm_context->local_context.capability.data_transfer_size =
                (uint32_t)request_size;

            /*
             * H2 specific: mark the LAST_CHUNK when the remaining bytes
             * exactly match -- OR let the fuzzer trigger it early by making
             * chunk_size large. We set LAST_CHUNK on the tail so the
             * finalisation branch runs even when the assembled total does
             * NOT equal large_message_size (the mismatch under test).
             */
            if ((bytes_total - bytes_sent) <=
                (sizeof(spdm_chunk_send_request_t) +
                 (size_t)chunk_send_request->chunk_size)) {
                chunk_send_request->header.param1 =
                    SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            } else {
                chunk_send_request->header.param1 = 0;
            }
        }

        size_t response_size = sizeof(response);
        libspdm_return_t status = libspdm_get_response_chunk_send(
            g_spdm_context,
            request_size, request,
            &response_size, response);

        request += request_size;
        bytes_sent += request_size;
        chunk_num++;

        if (status != LIBSPDM_STATUS_SUCCESS) {
            break;
        }

        /* Guard against runaway loops on tiny request_size. */
        if (request_size == 0) {
            break;
        }
        if (chunk_num > 4096) {
            break;
        }
    } while (bytes_sent < bytes_total);

    free(buf);
    return 0;
}