#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* These transport/io stub callbacks are only needed to satisfy registration;
 * the chunk-send responder path never actually invokes them in this harness. */
static libspdm_return_t dummy_send(void *spdm_context, size_t message_size,
                                   const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dummy_receive(void *spdm_context, size_t *message_size,
                                      void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dummy_encode(void *spdm_context, const uint32_t *session_id,
                                     bool is_app_message, bool is_requester,
                                     size_t message_size, void *message,
                                     size_t *transport_message_size,
                                     void **transport_message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message;
    (void)is_requester; (void)message_size; (void)message;
    (void)transport_message_size; (void)transport_message;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dummy_decode(void *spdm_context, uint32_t **session_id,
                                     bool *is_app_message, bool is_requester,
                                     size_t transport_message_size,
                                     void *transport_message,
                                     size_t *message_size, void **message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message;
    (void)is_requester; (void)transport_message_size; (void)transport_message;
    (void)message_size; (void)message;
    return LIBSPDM_STATUS_SUCCESS;
}

static bool dummy_acquire_sender(void *spdm_context, void **msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr; return true;
}
static void dummy_release_sender(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}
static bool dummy_acquire_receiver(void *spdm_context, void **msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr; return true;
}
static void dummy_release_receiver(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}

#define HARNESS_MAX_SPDM_MSG_SIZE 0x1200
#define HARNESS_TRANSPORT_HEADER  64
#define HARNESS_TRANSPORT_TAIL    64
#define HARNESS_SENDER_BUFFER     0x1200
#define HARNESS_RECEIVER_BUFFER   0x1200

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a chunk-send header plus the 32-bit large-message size. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1) {
        return 0;
    }
    if (size > HARNESS_MAX_SPDM_MSG_SIZE) {
        size = HARNESS_MAX_SPDM_MSG_SIZE;
    }

    /* ---- build a fresh responder context (public-API route-in) ---- */
    size_t context_size = libspdm_get_context_size();
    void *spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    libspdm_init_context(spdm_context);
    libspdm_register_device_io_func(spdm_context, dummy_send, dummy_receive);
    libspdm_register_transport_layer_func(
        spdm_context, HARNESS_MAX_SPDM_MSG_SIZE,
        HARNESS_TRANSPORT_HEADER, HARNESS_TRANSPORT_TAIL,
        dummy_encode, dummy_decode);
    libspdm_register_device_buffer_func(
        spdm_context, HARNESS_SENDER_BUFFER, HARNESS_RECEIVER_BUFFER,
        dummy_acquire_sender, dummy_release_sender,
        dummy_acquire_receiver, dummy_release_receiver);

    /* scratch buffer required by chunk machinery */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch = malloc(scratch_size);
    if (scratch == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);

    libspdm_context_t *ctx = (libspdm_context_t *)spdm_context;

    /* Negotiate a v1.2 connection with CHUNK capability so the chunk-send
     * responder actually processes the request (rather than erroring out). */
    ctx->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    ctx->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    ctx->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    ctx->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Oversized limits so the responder accepts the chunk and reaches the
     * scratch-buffer copy where the overflow lives. These are deliberately
     * larger than the actual scratch region for the first call, and are
     * re-derived from the fuzzed bytes on the continuation call. */
    ctx->local_context.capability.max_spdm_msg_size = HARNESS_MAX_SPDM_MSG_SIZE;
    ctx->local_context.capability.data_transfer_size = (uint32_t)size;

    /* ---- carve the request from the fuzz input (anchor mapping) ---- */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        free(scratch);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    spdm_chunk_send_request_t *req = (spdm_chunk_send_request_t *)request;
    /* Force the header to a shape the responder will dispatch on. */
    req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req->header.request_response_code = SPDM_CHUNK_SEND;

    uint8_t response[HARNESS_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    /* ---------- ROUTE 1: first chunk establishes send_info ---------- */
    /* chunk_seq_no must be 0 for the "first chunk" branch to be taken. */
    req->chunk_seq_no = 0;
    req->header.param1 &= (uint8_t)~SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;

    response_size = sizeof(response);
    libspdm_get_response_chunk_send(
        spdm_context, size, request, &response_size, response);

    /* ---------- oracle: scratch-region accounting invariant ---------- */
    /* Query the scratch buffer the responder uses for large-message
     * reassembly. For any correct implementation the large-message offset
     * plus its capacity must stay within the total scratch buffer. If the
     * fix merely narrowed the copy but left the offset/capacity bookkeeping
     * inconsistent, this disagreement surfaces even without a crash. */
    {
        void *sb = NULL;
        size_t sb_size = 0;
        libspdm_get_scratch_buffer(spdm_context, &sb, &sb_size);
        if (sb != NULL) {
            uint32_t lm_off = libspdm_get_scratch_buffer_large_message_offset(ctx);
            uint32_t lm_cap = libspdm_get_scratch_buffer_large_message_capacity(ctx);
            if ((size_t)lm_off + (size_t)lm_cap > sb_size) {
                fprintf(stderr,
                        "[oracle:scratch_large_msg] offset(%u)+capacity(%u) > scratch(%zu)\n",
                        lm_off, lm_cap, sb_size);
                abort();
            }
        }
    }

    /* ---------- ROUTE 2: continuation chunk (send_info->chunk_in_use) ----------
     * If the first chunk was accepted, chunk_context.send.chunk_in_use is now
     * set. A second call drives the responder down the *else* branch inside
     * libspdm_get_response_chunk_send, where the chunk payload is appended at
     * an accumulated offset into the large-message scratch region — a distinct
     * path into libspdm_copy_mem from the single-shot case1 route. */
    if (ctx->chunk_context.send.chunk_in_use) {
        /* Build a continuation request in a second buffer from the same bytes
         * so the fuzzer's mutations can grow the accumulated offset. */
        size_t cont_size = size;
        uint8_t *cont = (uint8_t *)malloc(cont_size);
        if (cont != NULL) {
            memcpy(cont, data, cont_size);
            spdm_chunk_send_request_t *creq =
                (spdm_chunk_send_request_t *)cont;
            creq->header.spdm_version = SPDM_MESSAGE_VERSION_12;
            creq->header.request_response_code = SPDM_CHUNK_SEND;
            /* sequence number 1 -> continuation, not first chunk */
            creq->chunk_seq_no = 1;
            /* mark as last chunk on roughly half the inputs */
            if (data[0] & 0x1) {
                creq->header.param1 |=
                    SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }

            response_size = sizeof(response);
            libspdm_get_response_chunk_send(
                spdm_context, cont_size, cont, &response_size, response);

            free(cont);
        }
    }

    /* Exercise a data-query path that also funnels through libspdm_copy_mem
     * (libspdm_get_data -> libspdm_copy_mem), a sibling caller of the same
     * crash frame, after chunk state has been mutated. */
    {
        libspdm_data_parameter_t param;
        memset(&param, 0, sizeof(param));
        uint32_t cap_flags = 0;
        size_t dsz = sizeof(cap_flags);
        libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                         &param, &cap_flags, &dsz);
    }

    free(request);
    free(scratch);
    free(spdm_context);
    return 0;
}