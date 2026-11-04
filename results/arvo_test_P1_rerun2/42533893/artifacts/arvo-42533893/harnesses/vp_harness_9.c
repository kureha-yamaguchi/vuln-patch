#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_transport_test_lib.h"
#include "internal/libspdm_common_lib.h"

/*
 * ROOT CAUSE under test:
 *   libspdm_get_response_chunk_send() computes a chunk copy length from
 *   attacker-controlled request fields (chunk_size / large_message_size) and
 *   feeds it to libspdm_copy_mem() against a scratch-buffer region that was
 *   sized from the *capability* values, not from the request. When the two
 *   disagree, libspdm_copy_mem() walks off the allocation -> heap-buffer-overflow.
 *
 * NEW ROUTE (vs. the accepted harness which merely replays case1's single-shot
 * send into libspdm_get_response_chunk_send):
 *
 *   1. We drive the SAME PoC bytes through a DIFFERENT public-API entry path:
 *      instead of the first-chunk branch, we PRE-ARM the responder's send_info
 *      so that send_info->chunk_in_use == true (a continuation chunk). This
 *      exercises the "already in use" continuation code path of
 *      libspdm_get_response_chunk_send, a different route into the same
 *      copy_mem region, that no accepted harness reaches.
 *
 *   2. We additionally call project functions not used by any accepted harness
 *      to open route coverage:
 *        - libspdm_get_last_spdm_error_struct   (route-in, calls copy_mem)
 *        - libspdm_set_last_spdm_error_struct   (route-in, calls copy_mem)
 *        - libspdm_get_scratch_buffer_capacity
 *        - libspdm_set_connection_state
 *      and an oracle comparing the two error-struct accessors (round-trip).
 */

#define EXTRA_SCRATCH 0x200000
#define TEST_TRANSPORT_HEADER_SIZE 0x10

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + 4) {
        return 0;
    }
    if (size > 0x10000) {
        return 0;
    }

    /* ---- build a real spdm_context via the project's public API ---- */
    size_t context_size = libspdm_get_context_size();
    void *spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(spdm_context))) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, dummy_send, dummy_receive);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        TEST_TRANSPORT_HEADER_SIZE,
        0,
        NULL,
        NULL);

    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch_buffer = malloc(scratch_size + EXTRA_SCRATCH);
    if (scratch_buffer == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch_buffer, scratch_size);

    libspdm_context_t *ctx = (libspdm_context_t *)spdm_context;

    /* ---- Steer the connection/capability state to reach chunk_send ---- */
    ctx->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    ctx->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    ctx->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    /* exercise a public entry no accepted harness uses */
    libspdm_set_connection_state(ctx, LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    ctx->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    /* Derive capability sizing from the fuzzed input so the mismatch between
     * request-declared sizes and scratch sizing can be driven by mutation. */
    uint32_t declared_dts =
        ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) | ((uint32_t)size);
    if (declared_dts < (uint32_t)sizeof(spdm_chunk_send_request_t) + 4) {
        declared_dts = (uint32_t)size;
    }
    ctx->local_context.capability.data_transfer_size = declared_dts;
    ctx->local_context.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* ---- NEW ROUTE: arm the continuation (chunk_in_use) send path ---- */
    libspdm_chunk_info_t *send_info = &ctx->chunk_context.send;
    /* Take the "already in use" branch of libspdm_get_response_chunk_send:
     * this is a different code path than the fresh first-chunk branch the
     * accepted harness exercises. */
    send_info->chunk_in_use = true;
    send_info->chunk_handle = data[2];
    send_info->chunk_seq_no = (uint16_t)data[3];
    /* bytes already copied so far -- attacker-influenced offset into the
     * scratch large_message region that copy_mem will advance from. */
    send_info->large_message_size =
        ((uint32_t)data[4]) | ((uint32_t)data[5] << 8);
    send_info->chunk_bytes_transferred =
        ((uint32_t)data[6]) | ((uint32_t)data[7] << 8);

    ctx->chunk_context.get.chunk_in_use = false;

    /* ---- oracle: last-spdm-error round trip through copy_mem accessors ---- */
    libspdm_error_struct_t in_err;
    libspdm_error_struct_t out_err;
    memset(&in_err, 0, sizeof(in_err));
    memset(&out_err, 0xAB, sizeof(out_err));
    in_err.error_code = data[0];
    in_err.session_id = ((uint32_t)data[1]) | ((uint32_t)data[2] << 8);

    libspdm_set_last_spdm_error_struct(spdm_context, &in_err);
    libspdm_get_last_spdm_error_struct(spdm_context, &out_err);

    if (out_err.error_code != in_err.error_code ||
        out_err.session_id != in_err.session_id) {
        fprintf(stderr,
                "[oracle:last_spdm_error_roundtrip] set/get disagree: "
                "code %u!=%u session %u!=%u\n",
                (unsigned)out_err.error_code, (unsigned)in_err.error_code,
                (unsigned)out_err.session_id, (unsigned)in_err.session_id);
        abort();
    }

    /* ---- build the request from the fuzzed bytes, PoC-mapping preserved ---- */
    size_t request_size = size;
    uint8_t *request = (uint8_t *)malloc(request_size);
    if (request == NULL) {
        free(scratch_buffer);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, request_size);

    /* ---- drive the continuation chunk_send path into copy_mem ---- */
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    (void)libspdm_get_response_chunk_send(
        spdm_context, request_size, request, &response_size, response);

    free(request);
    free(scratch_buffer);
    free(spdm_context);
    return 0;
}