#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* Minimal device io stubs so init/register succeed. */
static libspdm_return_t my_send_message(void *spdm_context, size_t request_size,
                                        const void *request, uint64_t timeout)
{
    (void)spdm_context; (void)request_size; (void)request; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_receive_message(void *spdm_context, size_t *response_size,
                                           void **response, uint64_t timeout)
{
    (void)spdm_context; (void)response_size; (void)response; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_transport_encode(void *spdm_context, const uint32_t *session_id,
                                            bool is_app_message, bool is_requester,
                                            size_t message_size, void *message,
                                            size_t *transport_message_size,
                                            void **transport_message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message; (void)is_requester;
    *transport_message_size = message_size;
    *transport_message = message;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_transport_decode(void *spdm_context, uint32_t **session_id,
                                            bool *is_app_message, bool is_requester,
                                            size_t transport_message_size, void *transport_message,
                                            size_t *message_size, void **message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message; (void)is_requester;
    *message_size = transport_message_size;
    *message = transport_message;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_acquire_sender(void *spdm_context, void **msg_buf_ptr)
{
    static uint8_t buf[0x2000];
    (void)spdm_context; *msg_buf_ptr = buf; return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_sender(void *spdm_context, const void *msg_buf_ptr)
{ (void)spdm_context; (void)msg_buf_ptr; }
static libspdm_return_t my_acquire_receiver(void *spdm_context, void **msg_buf_ptr)
{
    static uint8_t buf[0x2000];
    (void)spdm_context; *msg_buf_ptr = buf; return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_receiver(void *spdm_context, const void *msg_buf_ptr)
{ (void)spdm_context; (void)msg_buf_ptr; }

#define DTS 0x1200u

static void *g_scratch = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a chunk send request header worth of bytes. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 4) {
        return 0;
    }

    size_t context_size = libspdm_get_context_size();
    void *spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(spdm_context))) {
        free(spdm_context);
        return 0;
    }

    libspdm_context_t *context = (libspdm_context_t *)spdm_context;

    libspdm_register_device_io_func(spdm_context, my_send_message, my_receive_message);
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          0, 0,
                                          my_transport_encode, my_transport_decode);
    libspdm_register_device_buffer_func(spdm_context,
                                        0x2000, 0x2000,
                                        my_acquire_sender, my_release_sender,
                                        my_acquire_receiver, my_release_receiver);

    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    g_scratch = malloc(scratch_size);
    if (g_scratch == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, g_scratch, scratch_size);

    /* Put the connection into a state that passes the early guards in
     * libspdm_get_response_chunk_send: version >= 1.2, chunk cap supported,
     * NORMAL response state, state >= AFTER_CAPABILITIES. */
    context->connection_info.version = (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    context->local_context.capability.data_transfer_size = DTS;
    context->local_context.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    context->chunk_context.get.chunk_in_use = false;

    /* ROUTE: drive the continuation-chunk path. Pre-mark the send chunk as
     * in-use so libspdm_get_response_chunk_send enters the 'else' branch,
     * which copies chunk bytes into the scratch large_message buffer using
     * offsets derived from the fuzzed request_size / chunk_size. This is a
     * different entry path into the same libspdm_copy_mem root cause than the
     * first-chunk path the recorded PoC exercises. */
    context->chunk_context.send.chunk_in_use = true;
    context->chunk_context.send.chunk_seq_no = 1;

    /* Build a request buffer from the fuzz input (anchor mapping: the raw
     * bytes ARE the request, no re-encoding). */
    size_t req_buf_size = size;
    uint8_t *request = (uint8_t *)malloc(req_buf_size);
    if (request == NULL) {
        free(g_scratch);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, req_buf_size);

    /* Overlay a chunk_send header consistent with version checks so the
     * guards pass and we reach the copy. Keep most fields fuzzer-controlled. */
    spdm_chunk_send_request_t *req = (spdm_chunk_send_request_t *)request;
    req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    req->header.request_response_code = SPDM_CHUNK_SEND;

    /* request_size derived from fuzz data so the chunk_size/request_size
     * relation can be driven into the overflow region. */
    size_t request_size = req_buf_size;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    /* First call: continuation-chunk path. */
    libspdm_get_response_chunk_send(spdm_context, request_size, request,
                                    &response_size, response);

    /* Second call: first-chunk path (chunk_in_use == false), another route
     * into the same code with the same fuzzed bytes. */
    context->chunk_context.send.chunk_in_use = false;
    context->chunk_context.send.chunk_seq_no = 0;
    response_size = sizeof(response);
    libspdm_get_response_chunk_send(spdm_context, request_size, request,
                                    &response_size, response);

    free(request);
    free(g_scratch);
    g_scratch = NULL;
    free(spdm_context);
    return 0;
}