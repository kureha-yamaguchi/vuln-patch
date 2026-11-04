#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "industry_standard/spdm.h"

/* The responder chunk_send entry point lives in the responder lib. */
libspdm_return_t libspdm_get_response_chunk_send(
    libspdm_context_t *spdm_context,
    size_t request_size,
    const void *request,
    size_t *response_size,
    void *response);

#define LOCAL_BUF_SEND     0x2000
#define LOCAL_BUF_RECEIVE  0x2000

static libspdm_return_t fake_send(void *ctx, size_t s, const void *b, uint64_t t)
{
    (void)ctx; (void)s; (void)b; (void)t;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t fake_receive(void *ctx, size_t *s, void **b, uint64_t t)
{
    (void)ctx; (void)s; (void)b; (void)t;
    return LIBSPDM_STATUS_SUCCESS;
}

static uint8_t g_sender[LOCAL_BUF_SEND];
static uint8_t g_receiver[LOCAL_BUF_RECEIVE];

static libspdm_return_t acquire_sender(void *ctx, void **b)
{
    (void)ctx; *b = g_sender; return LIBSPDM_STATUS_SUCCESS;
}
static void release_sender(void *ctx, const void *b) { (void)ctx; (void)b; }
static libspdm_return_t acquire_receiver(void *ctx, void **b)
{
    (void)ctx; *b = g_receiver; return LIBSPDM_STATUS_SUCCESS;
}
static void release_receiver(void *ctx, const void *b) { (void)ctx; (void)b; }

static libspdm_return_t fake_transport_encode(
    void *ctx, const uint32_t *session_id, bool is_requester,
    bool is_app_message, size_t msg_size, void *msg,
    size_t *tmsg_size, void **tmsg)
{
    (void)ctx; (void)session_id; (void)is_requester; (void)is_app_message;
    *tmsg = msg; *tmsg_size = msg_size;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t fake_transport_decode(
    void *ctx, uint32_t **session_id, bool *is_requester,
    bool *is_app_message, size_t tmsg_size, void *tmsg,
    size_t *msg_size, void **msg)
{
    (void)ctx; (void)session_id; (void)is_requester; (void)is_app_message;
    *msg = tmsg; *msg_size = tmsg_size;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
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

    libspdm_register_device_io_func(spdm_context, fake_send, fake_receive);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        0, /* transport header size */
        0, /* transport tail size */
        fake_transport_encode,
        fake_transport_decode);
    libspdm_register_device_buffer_func(
        spdm_context,
        LOCAL_BUF_SEND, LOCAL_BUF_RECEIVE,
        acquire_sender, release_sender,
        acquire_receiver, release_receiver);

    /* Provide the required scratch buffer. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    uint8_t *scratch = NULL;
    if (scratch_size > 0) {
        scratch = (uint8_t *)malloc(scratch_size);
        if (scratch == NULL) {
            free(spdm_context);
            return 0;
        }
        libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);
    }

    /* Set a V1.2 connection, capabilities, and NORMAL state so the chunk_send
     * path is reached rather than short-circuiting into an error response. */
    libspdm_data_parameter_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;

    spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &version, sizeof(version));

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    uint32_t cap_flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &cap_flags, sizeof(cap_flags));

    uint32_t data_transfer_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &data_transfer_size, sizeof(data_transfer_size));

    uint32_t max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &max_spdm_msg_size, sizeof(max_spdm_msg_size));

    context->connection_info.version = version;
    context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    libspdm_set_connection_state(spdm_context, LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /* Keep data_transfer_size moderate to exercise the chunk boundary checks. */
    context->local_context.capability.data_transfer_size = (uint32_t)size;
    if (context->local_context.capability.data_transfer_size <
        sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        context->local_context.capability.data_transfer_size =
            (uint32_t)(sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 1);
    }

    /* Build a request copy from the fuzz input (anchor mapping: raw bytes). */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        free(scratch);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    spdm_chunk_send_request_t *chunk_req = (spdm_chunk_send_request_t *)request;
    /* Force a valid version/code in the header so we pass the version gates
     * and reach the reassembly / copy_mem logic. */
    chunk_req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_req->header.request_response_code = SPDM_CHUNK_SEND;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    /* ROUTE A: first chunk (chunk_seq_no == 0 path), which parses
     * large_message_size and copies the first chunk into scratch. */
    chunk_req->chunk_seq_no = 0;
    /* chunk_size derived from input so the fuzzer can vary it. */
    size_t avail = size - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);
    if (avail > 0xFFFF) {
        avail = 0xFFFF;
    }
    /* Let the raw bytes drive chunk_size but keep it within bounds initially. */
    if (chunk_req->chunk_size == 0 || chunk_req->chunk_size > avail) {
        chunk_req->chunk_size = (uint16_t)avail;
    }

    libspdm_return_t status = libspdm_get_response_chunk_send(
        spdm_context, size, request, &response_size, response);

    /* Oracle: a successful response must never exceed the caller buffer. */
    if (status == LIBSPDM_STATUS_SUCCESS && response_size > sizeof(response)) {
        fprintf(stderr,
                "[oracle:chunk_send_resp_overrun] response_size=%zu > buf=%zu\n",
                response_size, sizeof(response));
        abort();
    }

    /* ROUTE B: if the first chunk established a reassembly session
     * (chunk_in_use), drive a SECOND chunk (chunk_seq_no != 0) directly.
     * This exercises the copy_mem into scratch at the second-chunk offset,
     * a sibling path to the first-chunk overflow the fix targeted. */
    if (context->chunk_context.send.chunk_in_use) {
        spdm_chunk_send_request_t *chunk2 = (spdm_chunk_send_request_t *)request;
        chunk2->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk2->header.request_response_code = SPDM_CHUNK_SEND;
        chunk2->chunk_seq_no = 1;
        /* For non-first chunks there is no large_message_size prefix, so
         * chunk payload begins right after the header. Size it from input. */
        size_t avail2 = size - sizeof(spdm_chunk_send_request_t);
        if (avail2 > 0xFFFF) {
            avail2 = 0xFFFF;
        }
        if (chunk2->chunk_size == 0 || chunk2->chunk_size > avail2) {
            chunk2->chunk_size = (uint16_t)avail2;
        }

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context, size, request, &response_size, response);

        if (status == LIBSPDM_STATUS_SUCCESS && response_size > sizeof(response)) {
            fprintf(stderr,
                    "[oracle:chunk_send_resp_overrun2] response_size=%zu > buf=%zu\n",
                    response_size, sizeof(response));
            abort();
        }
    }

    free(request);
    free(scratch);
    free(spdm_context);
    return 0;
}