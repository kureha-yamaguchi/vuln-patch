#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"

/* Minimal device IO stubs (the library requires them registered). */
static libspdm_return_t dummy_send(void *spdm_context, size_t request_size,
                                   const void *request, uint64_t timeout)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_receive(void *spdm_context, size_t *response_size,
                                      void **response, uint64_t timeout)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_encode(void *spdm_context, const uint32_t *session_id,
                                     bool is_app_message, bool is_requester,
                                     size_t message_size, void *message,
                                     size_t *transport_message_size,
                                     void **transport_message)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_decode(void *spdm_context, uint32_t **session_id,
                                     bool *is_app_message, bool is_requester,
                                     size_t transport_message_size, void *transport_message,
                                     size_t *message_size, void **message)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_acquire_sender(void *spdm_context, void **msg_buf_ptr)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static void dummy_release_sender(void *spdm_context, const void *msg_buf_ptr) {}
static libspdm_return_t dummy_acquire_receiver(void *spdm_context, void **msg_buf_ptr)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static void dummy_release_receiver(void *spdm_context, const void *msg_buf_ptr) {}

#define LOCAL_DATA_TRANSFER_SIZE   0x1200
#define LOCAL_MAX_SPDM_MSG_SIZE    0x1200

static void setup_connection(libspdm_context_t *spdm_context)
{
    libspdm_data_parameter_t parameter;
    uint8_t u8;
    uint32_t u32;
    size_t data_size;

    /* Make the connection version >= 1.2 so chunk send is reachable. */
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Advertise CHUNK capability (both local responder and connection flags). */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    data_size = sizeof(u32);
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, data_size);

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    u32 = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    data_size = sizeof(u32);
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &u32, data_size);

    u8 = SPDM_MESSAGE_VERSION_12;
    (void)u8;

    /* data_transfer_size / max_spdm_msg_size */
    spdm_context->local_context.capability.data_transfer_size = LOCAL_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.max_spdm_msg_size = LOCAL_MAX_SPDM_MSG_SIZE;
    spdm_context->connection_info.capability.data_transfer_size = LOCAL_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size = LOCAL_MAX_SPDM_MSG_SIZE;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t ctx_size;
    void *spdm_context;
    size_t scratch_size;
    void *scratch_buffer;

    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 4) {
        return 0;
    }

    ctx_size = libspdm_get_context_size();
    spdm_context = malloc(ctx_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (libspdm_init_context(spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, dummy_send, dummy_receive);
    libspdm_register_transport_layer_func(spdm_context,
                                          LOCAL_MAX_SPDM_MSG_SIZE,
                                          64, 64,
                                          dummy_encode, dummy_decode);
    libspdm_register_device_buffer_func(spdm_context,
                                        LOCAL_MAX_SPDM_MSG_SIZE,
                                        LOCAL_MAX_SPDM_MSG_SIZE,
                                        dummy_acquire_sender, dummy_release_sender,
                                        dummy_acquire_receiver, dummy_release_receiver);

    scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    scratch_buffer = malloc(scratch_size);
    if (scratch_buffer == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch_buffer, scratch_size);

    setup_connection((libspdm_context_t *)spdm_context);

    /*
     * NEW ROUTE: instead of the case1 harness single-shot first-chunk path,
     * we drive TWO chunk_send requests through libspdm_get_response_chunk_send,
     * forcing the responder into the send_info->chunk_in_use==true subsequent
     * chunk branch on the second call -- a path the accepted harness never
     * walks (it only exercises !send_info->chunk_in_use first-chunk setup).
     *
     * The fuzzed bytes are the request buffer, passed to the real API exactly
     * as the reference chunk_send harness constructs it (no re-encoding).
     */

    uint8_t *request = malloc(size);
    if (request == NULL) {
        free(scratch_buffer);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    uint8_t response[LOCAL_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    libspdm_context_t *ctx = (libspdm_context_t *)spdm_context;

    /* ---- First chunk: seq 0, carries the large_message_size header ---- */
    {
        spdm_chunk_send_request_t *req0 = (spdm_chunk_send_request_t *)request;
        size_t hdr_overhead = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);

        if (size <= hdr_overhead) {
            goto cleanup;
        }

        /* Derive a chunk_size that fits inside the buffer and is non-zero. */
        uint16_t max_chunk = (uint16_t)(size - hdr_overhead);
        if (max_chunk == 0) {
            goto cleanup;
        }
        if (req0->chunk_size == 0 || req0->chunk_size > max_chunk) {
            req0->chunk_size = max_chunk;
        }
        req0->chunk_seq_no = 0;
        /* clear LAST_CHUNK so chunk_in_use becomes set and a second call matters */
        req0->header.param1 &= (uint8_t)~SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
        req0->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        req0->header.request_response_code = SPDM_CHUNK_SEND;

        /* large_message_size the responder will commit scratch to */
        uint32_t large_message_size = *(uint32_t *)(req0 + 1);

        size_t request_size = hdr_overhead + req0->chunk_size;
        if (request_size > size) {
            request_size = size;
        }

        ctx->local_context.capability.data_transfer_size = (uint32_t)request_size;

        response_size = sizeof(response);
        libspdm_return_t status = libspdm_get_response_chunk_send(
            ctx, request_size, request, &response_size, response);

        /*
         * ORACLE: if the first chunk was accepted and the responder is now
         * mid-reassembly, the scratch large-message region it allocated must
         * be able to hold the large_message_size it committed to. If the
         * reported capacity is smaller than the advertised large_message_size
         * the responder will later copy_mem past that buffer -- the exact
         * root cause of the known overflow, surfaced here as an invariant
         * rather than waiting for the crashing copy.
         */
        if (status == LIBSPDM_STATUS_SUCCESS && ctx->chunk_context.send.chunk_in_use) {
            uint32_t cap = libspdm_get_scratch_buffer_large_message_capacity(ctx);
            if (large_message_size > cap) {
                fprintf(stderr,
                        "[oracle:chunk-large-msg-cap] committed large_message_size=%u exceeds scratch large-message capacity=%u\n",
                        large_message_size, cap);
                abort();
            }
        }

        if (status != LIBSPDM_STATUS_SUCCESS) {
            goto cleanup;
        }
    }

    /* ---- Second chunk: subsequent-chunk branch (chunk_in_use == true) ---- */
    if (ctx->chunk_context.send.chunk_in_use) {
        /*
         * Reuse the same fuzzed buffer as a subsequent chunk request. The
         * subsequent-chunk layout has NO large_message_size field, so the
         * data offset differs -- this drives copy_mem with a different
         * (chunk, calc_max_chunk_size) relationship than the first-chunk path.
         */
        spdm_chunk_send_request_t *req1 = (spdm_chunk_send_request_t *)request;
        size_t hdr_overhead2 = sizeof(spdm_chunk_send_request_t);

        if (size <= hdr_overhead2) {
            goto cleanup;
        }

        uint16_t max_chunk2 = (uint16_t)(size - hdr_overhead2);
        if (max_chunk2 == 0) {
            goto cleanup;
        }
        if (req1->chunk_size == 0 || req1->chunk_size > max_chunk2) {
            req1->chunk_size = max_chunk2;
        }
        req1->chunk_seq_no = 1;
        req1->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        req1->header.request_response_code = SPDM_CHUNK_SEND;
        /* mark as last chunk to drive the reassembly completion copy */
        req1->header.param1 |= SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;

        size_t request_size2 = hdr_overhead2 + req1->chunk_size;
        if (request_size2 > size) {
            request_size2 = size;
        }
        ctx->local_context.capability.data_transfer_size = (uint32_t)request_size2;

        response_size = sizeof(response);
        (void)libspdm_get_response_chunk_send(
            ctx, request_size2, request, &response_size, response);
    }

cleanup:
    free(request);
    free(scratch_buffer);
    free(spdm_context);
    return 0;
}