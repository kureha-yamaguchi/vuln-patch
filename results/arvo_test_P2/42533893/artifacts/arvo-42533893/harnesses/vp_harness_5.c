#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "internal/libspdm_common_lib.h"

/* Minimal device IO stubs (never actually invoked in this path). */
static libspdm_return_t my_send(void *ctx, size_t s, const void *m, uint64_t t)
{
    (void)ctx; (void)s; (void)m; (void)t;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_recv(void *ctx, size_t *s, void **m, uint64_t t)
{
    (void)ctx; (void)s; (void)m; (void)t;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_acq_send(void *ctx, void **b)
{
    (void)ctx; (void)b;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_rel_send(void *ctx, const void *b) { (void)ctx; (void)b; }
static libspdm_return_t my_acq_recv(void *ctx, void **b)
{
    (void)ctx; (void)b;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_rel_recv(void *ctx, const void *b) { (void)ctx; (void)b; }

static libspdm_return_t my_transport_encode(
    void *ctx, const uint32_t *session_id, bool is_app, bool is_requester,
    size_t msg_size, void *msg, size_t *tr_size, void **tr_msg)
{
    (void)ctx; (void)session_id; (void)is_app; (void)is_requester;
    (void)msg_size; (void)msg; (void)tr_size; (void)tr_msg;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_transport_decode(
    void *ctx, uint32_t **session_id, bool *is_app, bool is_requester,
    size_t tr_size, void *tr_msg, size_t *msg_size, void **msg)
{
    (void)ctx; (void)session_id; (void)is_app; (void)is_requester;
    (void)tr_size; (void)tr_msg; (void)msg_size; (void)msg;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 4) {
        return 0;
    }

    /* ---- Build an SPDM context from scratch (new route) ---- */
    size_t ctx_size = libspdm_get_context_size();
    void *spdm_context = malloc(ctx_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (libspdm_init_context(spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, my_send, my_recv);
    libspdm_register_transport_layer_func(
        spdm_context, LIBSPDM_MAX_SPDM_MSG_SIZE, 0, 0,
        my_transport_encode, my_transport_decode);
    libspdm_register_device_buffer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE, LIBSPDM_MAX_SPDM_MSG_SIZE,
        my_acq_send, my_rel_send, my_acq_recv, my_rel_recv);

    /* Scratch buffer required for chunk reassembly. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch = malloc(scratch_size);
    if (scratch == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);

    libspdm_data_parameter_t parameter;
    uint32_t data32;
    uint8_t data8;

    /* Version 1.2 connection. */
    spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 <<
                                    SPDM_VERSION_NUMBER_SHIFT_BIT;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &version, sizeof(version));

    /* Enable CHUNK capability on the responder side. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    data32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &data32, sizeof(data32));

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &data32, sizeof(data32));

    /* Reasonable transfer / message sizes. */
    data32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &data32, sizeof(data32));
    data32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &data32, sizeof(data32));

    /* Measurement/hash algo so set_data succeeds consistently. */
    data32 = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO, &parameter,
                     &data32, sizeof(data32));

    (void)data8;

    libspdm_set_connection_state(spdm_context,
                                 LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /* ---- Feed chunk_send request sequence from the fuzz input ---- */
    /* Copy the fuzz input into a dedicated buffer so OOB reads inside the
     * responder are caught by ASan against THIS allocation, exactly like the
     * original PoC (test_buffer) path. */
    uint8_t *request_buf = (uint8_t *)malloc(size);
    if (request_buf == NULL) {
        free(scratch);
        free(spdm_context);
        return 0;
    }
    memcpy(request_buf, data, size);

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    size_t bytes_total = size;
    size_t bytes_sent = 0;
    uint8_t *request = request_buf;
    unsigned chunk_num = 0;

    for (;;) {
        spdm_chunk_send_request_t *req;
        size_t request_size;

        if (chunk_num == 0) {
            if (bytes_total < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
                break;
            }
            req = (spdm_chunk_send_request_t *)request;
            request_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                           req->chunk_size;
            /* Ensure remaining space holds chunk_size (new-route variant of the
             * patched guard, but we also validate against the actual buffer). */
            if ((size_t)(bytes_total - sizeof(spdm_chunk_send_request_t) -
                         sizeof(uint32_t)) < req->chunk_size) {
                break;
            }
            /* ensure header version is right so responder proceeds */
            req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
            req->header.request_response_code = SPDM_CHUNK_SEND;
        } else {
            if (bytes_total - bytes_sent < sizeof(spdm_chunk_send_request_t)) {
                break;
            }
            req = (spdm_chunk_send_request_t *)request;
            request_size = sizeof(spdm_chunk_send_request_t) + req->chunk_size;
            if ((size_t)(bytes_total - bytes_sent -
                         sizeof(spdm_chunk_send_request_t)) < req->chunk_size) {
                break;
            }
            req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
            req->header.request_response_code = SPDM_CHUNK_SEND;
            if (bytes_total - bytes_sent == request_size) {
                req->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        /* Oracle: request_size claims to consume [request, request+request_size)
         * out of request_buf. If that window exceeds the real allocation, the
         * responder is about to be handed an out-of-bounds length — a correct
         * harness/library must never pass such a request_size. */
        {
            size_t offset = (size_t)(request - request_buf);
            if (offset > bytes_total || request_size > bytes_total - offset) {
                fprintf(stderr,
                    "[oracle:chunk_send_oob_request_size] request_size=%zu "
                    "exceeds remaining buffer=%zu at offset=%zu\n",
                    request_size, bytes_total - offset, offset);
                abort();
            }
        }

        size_t response_size = sizeof(response);
        libspdm_return_t status = libspdm_get_response_chunk_send(
            spdm_context, request_size, request, &response_size, response);

        request += request_size;
        bytes_sent += request_size;
        chunk_num++;

        if (status != LIBSPDM_STATUS_SUCCESS) {
            break;
        }
        if (bytes_sent >= bytes_total) {
            break;
        }
    }

    free(request_buf);
    free(scratch);
    free(spdm_context);
    return 0;
}