#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"

/* These are small device-io stubs; the responder path we exercise does not
 * actually transmit, but libspdm_init_context expects something registered. */
static libspdm_return_t fuzz_send_message(void *spdm_context, size_t message_size,
                                          const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t fuzz_receive_message(void *spdm_context, size_t *message_size,
                                             void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_RECEIVE_FAIL;
}
static libspdm_return_t fuzz_transport_encode(void *spdm_context, uint32_t *session_id,
                                              bool is_app_message, bool is_requester,
                                              size_t spdm_message_size,
                                              void *spdm_message,
                                              size_t *transport_message_size,
                                              void **transport_message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message; (void)is_requester;
    (void)spdm_message_size; (void)spdm_message;
    (void)transport_message_size; (void)transport_message;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t fuzz_transport_decode(void *spdm_context, uint32_t **session_id,
                                              bool *is_app_message, bool is_requester,
                                              size_t transport_message_size,
                                              void *transport_message,
                                              size_t *message_size, void **message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message; (void)is_requester;
    (void)transport_message_size; (void)transport_message;
    (void)message_size; (void)message;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t fuzz_acquire_sender(void *spdm_context, void **msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
    return LIBSPDM_STATUS_SUCCESS;
}
static void fuzz_release_sender(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}
static libspdm_return_t fuzz_acquire_receiver(void *spdm_context, void **msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
    return LIBSPDM_STATUS_SUCCESS;
}
static void fuzz_release_receiver(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}

#define FUZZ_TRANSPORT_HEADER_SIZE 64
#define FUZZ_TRANSPORT_TAIL_SIZE 64
#define FUZZ_SENDER_BUFFER_SIZE 0x1200
#define FUZZ_RECEIVER_BUFFER_SIZE 0x1200

static void fuzz_setup_connection(libspdm_context_t *spdm_context)
{
    /* Bring the connection just far enough that chunk_send passes its
     * version/capability/state gates and reaches the copy region. */
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    spdm_context->local_context.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    spdm_context->local_context.capability.data_transfer_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t context_size;
    libspdm_context_t *spdm_context;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    libspdm_return_t status;

    /* Must at least hold a chunk_send request header; mirror the reference
     * harness's bytes-to-API mapping: the raw input IS the request buffer. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }
    if (size > LIBSPDM_MAX_SPDM_MSG_SIZE) {
        return 0;
    }

    context_size = libspdm_get_context_size();
    spdm_context = (libspdm_context_t *)malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    status = libspdm_init_context(spdm_context);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, fuzz_send_message, fuzz_receive_message);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        FUZZ_TRANSPORT_HEADER_SIZE,
        FUZZ_TRANSPORT_TAIL_SIZE,
        fuzz_transport_encode,
        fuzz_transport_decode);
    libspdm_register_device_buffer_func(
        spdm_context,
        FUZZ_SENDER_BUFFER_SIZE,
        FUZZ_RECEIVER_BUFFER_SIZE,
        fuzz_acquire_sender,
        fuzz_release_sender,
        fuzz_acquire_receiver,
        fuzz_release_receiver);

    scratch_buffer_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    scratch_buffer = malloc(scratch_buffer_size);
    if (scratch_buffer == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch_buffer, scratch_buffer_size);

    fuzz_setup_connection(spdm_context);

    /* Copy the fuzz input into an exactly-sized heap buffer so that any
     * out-of-bounds read inside libspdm_get_response_chunk_send's copy_mem
     * lands on ASan-poisoned redzone, exactly as the original PoC did. */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        free(scratch_buffer);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    /*
     * NEW ROUTE: issue the chunk_send response multiple times against the
     * SAME context. The first call may establish send_info->chunk_in_use
     * (first-chunk branch). Subsequent calls drive the continuation branch
     * (send_info->chunk_in_use == true) which the single-call reference
     * harness never reaches; that branch copies into the scratch buffer at
     * send_info->chunk_bytes_transferred and depends on
     * libspdm_get_scratch_buffer_large_message_offset/capacity, a distinct
     * path into libspdm_copy_mem.
     */
    size_t offset = 0;
    int iter;
    for (iter = 0; iter < 4; iter++) {
        if (offset + sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) > size) {
            break;
        }

        const spdm_chunk_send_request_t *hdr =
            (const spdm_chunk_send_request_t *)(request + offset);

        /* Choose a request_size that mirrors the unit-test harness's framing
         * for the current chunk, but clamp to what remains so we feed a real
         * buffer. The mismatch between chunk_size (attacker) and the actual
         * remaining bytes is exactly the overflow condition. */
        size_t request_size;
        if (iter == 0) {
            request_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                           hdr->chunk_size;
        } else {
            request_size = sizeof(spdm_chunk_send_request_t) + hdr->chunk_size;
        }
        if (request_size > size - offset) {
            request_size = size - offset;
        }
        if (request_size < sizeof(spdm_chunk_send_request_t)) {
            break;
        }

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context,
            request_size,
            request + offset,
            &response_size,
            response);

        /* Oracle: a successful response must never claim to be larger than
         * the buffer it was written into. Any correct implementation honours
         * the caller-provided response buffer size. */
        if (status == LIBSPDM_STATUS_SUCCESS && response_size > sizeof(response)) {
            fprintf(stderr,
                    "[oracle:resp_size_overrun] response_size=%zu exceeds buffer=%zu\n",
                    response_size, sizeof(response));
            abort();
        }

        if (status != LIBSPDM_STATUS_SUCCESS) {
            break;
        }

        if (request_size == 0) {
            break;
        }
        offset += request_size;
    }

    free(request);
    free(scratch_buffer);
    free(spdm_context);
    return 0;
}