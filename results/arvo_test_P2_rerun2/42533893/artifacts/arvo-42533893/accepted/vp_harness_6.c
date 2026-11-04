#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"
#include "industry_standard/spdm.h"

#ifndef LIBSPDM_MAX_SPDM_MSG_SIZE
#define LIBSPDM_MAX_SPDM_MSG_SIZE 0x1200
#endif

static libspdm_return_t dummy_send(void *ctx, size_t s, const void *m, uint64_t t)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_recv(void *ctx, size_t *s, void **m, uint64_t t)
{
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_acq_send(void *ctx, void **buf)
{
    static uint8_t sbuf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    *buf = sbuf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void dummy_rel_send(void *ctx, const void *buf) {}
static libspdm_return_t dummy_acq_recv(void *ctx, void **buf)
{
    static uint8_t rbuf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    *buf = rbuf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void dummy_rel_recv(void *ctx, const void *buf) {}

static libspdm_return_t dummy_encode(void *ctx, const uint32_t *sid, bool is_app,
                                     bool is_req, size_t sz, void *m, size_t *o, void **om)
{
    *o = sz;
    *om = m;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t dummy_decode(void *ctx, uint32_t **sid, bool *is_app,
                                     bool is_req, size_t sz, void *m, size_t *o, void **om)
{
    *o = sz;
    *om = m;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Minimum we need: at least one chunk_send_request header + large_message_size. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }
    if (size > LIBSPDM_MAX_SPDM_MSG_SIZE) {
        size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    }

    /* Build the SPDM responder context via the real public API. */
    size_t ctx_size = libspdm_get_context_size();
    void *spdm_context = malloc(ctx_size);
    if (spdm_context == NULL) {
        return 0;
    }
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(spdm_context))) {
        free(spdm_context);
        return 0;
    }

    libspdm_context_t *context = (libspdm_context_t *)spdm_context;

    libspdm_register_device_io_func(spdm_context, dummy_send, dummy_recv);
    libspdm_register_transport_layer_func(
        spdm_context, LIBSPDM_MAX_SPDM_MSG_SIZE, 64, 64, dummy_encode, dummy_decode);
    libspdm_register_device_buffer_func(
        spdm_context, LIBSPDM_MAX_SPDM_MSG_SIZE, LIBSPDM_MAX_SPDM_MSG_SIZE,
        dummy_acq_send, dummy_rel_send, dummy_acq_recv, dummy_rel_recv);

    /* Provide a scratch buffer, required by the chunk-send path. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch = malloc(scratch_size);
    if (scratch == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);

    /* Configure version + chunk capabilities. */
    libspdm_data_parameter_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;

    spdm_version_number_t ver;
    memset(&ver, 0, sizeof(ver));
    ver = (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                     &ver, sizeof(ver));

    uint32_t cap_flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &cap_flags, sizeof(cap_flags));

    uint32_t cap_flags_conn =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &cap_flags_conn, sizeof(cap_flags_conn));

    uint32_t data_transfer_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &data_transfer_size, sizeof(data_transfer_size));

    uint32_t max_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &max_msg_size, sizeof(max_msg_size));

    libspdm_set_connection_state(spdm_context,
                                 LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /*
     * NEW ROUTE: multi-chunk send loop driven straight from fuzz bytes.
     *
     * Rather than copying the reference harness's single-shot setup, we treat
     * (data,size) as a stream of chunk_send_request messages and iterate,
     * which exercises the subsequent-chunk (else) branch of the responder and
     * the chunk_in_use==true code path inside libspdm_get_response_chunk_send,
     * where the offset into the scratch buffer is accumulated.  We deliberately
     * do NOT re-apply the fuzz-harness's own bounds checks (those are what the
     * fix changed) so that the real library bounds logic is what gets tested.
     */
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    const uint8_t *cursor = data;
    size_t remaining = size;
    unsigned iter = 0;
    uint16_t prev_seq = 0;

    while (remaining >= sizeof(spdm_chunk_send_request_t) && iter < 8) {
        spdm_chunk_send_request_t *req = (spdm_chunk_send_request_t *)cursor;

        /* Normalize header so the request passes the early version/code gates
         * but let chunk_size / chunk_seq_no / large_message_size stay fuzzed. */
        req->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        req->header.request_response_code = SPDM_CHUNK_SEND;

        /* Alternate: first iteration is chunk_seq_no 0 (start of transfer),
         * later iterations carry an incrementing sequence number. */
        if (iter == 0) {
            req->chunk_seq_no = 0;
        } else {
            req->chunk_seq_no = (uint16_t)(prev_seq + 1);
        }
        prev_seq = req->chunk_seq_no;

        /* Hand the whole remaining span to the responder as request_size.
         * This lets the library's own internal size arithmetic decide what is
         * in-bounds, which is exactly the region the patch touched. */
        size_t request_size = remaining;

        size_t response_size = sizeof(response);
        memset(response, 0, sizeof(response));

        libspdm_return_t status = libspdm_get_response_chunk_send(
            context, request_size, cursor, &response_size, response);

        /* Metamorphic / invariant oracle: a successful or error response must
         * never exceed the buffer we provided. */
        if (response_size > sizeof(response)) {
            fprintf(stderr,
                    "[oracle:chunk_send_resp_overflow] response_size=%zu > buf=%zu\n",
                    response_size, sizeof(response));
            abort();
        }

        if (status != LIBSPDM_STATUS_SUCCESS) {
            break;
        }

        /* Advance by at least the fixed header so we make progress even when
         * chunk_size is zero; move forward by header-size each step. */
        size_t step = sizeof(spdm_chunk_send_request_t);
        if (step >= remaining) {
            break;
        }
        cursor += step;
        remaining -= step;
        iter++;
    }

    free(scratch);
    free(spdm_context);
    return 0;
}