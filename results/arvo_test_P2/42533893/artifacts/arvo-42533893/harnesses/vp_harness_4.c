#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"

/* Minimal device IO stubs required by libspdm_init_context setup. */
static libspdm_return_t my_send_message(void *spdm_context, size_t message_size,
                                        const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_receive_message(void *spdm_context, size_t *message_size,
                                           void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t my_acquire_sender_buffer(void *context, void **msg_buf_ptr)
{
    (void)context; (void)msg_buf_ptr; return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_sender_buffer(void *context, const void *msg_buf_ptr)
{
    (void)context; (void)msg_buf_ptr;
}
static libspdm_return_t my_acquire_receiver_buffer(void *context, void **msg_buf_ptr)
{
    (void)context; (void)msg_buf_ptr; return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_receiver_buffer(void *context, const void *msg_buf_ptr)
{
    (void)context; (void)msg_buf_ptr;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    libspdm_return_t status;
    void *spdm_context;
    size_t context_size;
    size_t scratch_size;
    void *scratch_buffer;
    uint8_t *request_copy;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }
    if (size > 0x8000) {
        return 0; /* keep scratch allocations bounded */
    }

    context_size = libspdm_get_context_size();
    spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (libspdm_init_context(spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, my_send_message, my_receive_message);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        0, 0,
        NULL, NULL);
    libspdm_register_device_buffer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        my_acquire_sender_buffer,
        my_release_sender_buffer,
        my_acquire_receiver_buffer,
        my_release_receiver_buffer);

    scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    scratch_buffer = malloc(scratch_size);
    if (scratch_buffer == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch_buffer, scratch_size);

    /* Enable the connection version and capability so chunk send is reachable. */
    {
        libspdm_data_parameter_t parameter;
        spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
        uint32_t cap_flags =
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        uint32_t data_transfer_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
        uint32_t max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION,
                               &parameter, &version, sizeof(version));

        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                               &parameter, &cap_flags, sizeof(cap_flags));
        (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                               &parameter, &data_transfer_size,
                               sizeof(data_transfer_size));
        (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                               &parameter, &max_spdm_msg_size,
                               sizeof(max_spdm_msg_size));
    }

    libspdm_set_connection_state((libspdm_context_t *)spdm_context,
                                 LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /* Anchor: pass the PoC bytes directly as the chunk-send request, same
     * mapping as the reference harness (test_buffer == data). */
    request_copy = (uint8_t *)malloc(size);
    if (request_copy == NULL) {
        free(scratch_buffer);
        free(spdm_context);
        return 0;
    }
    memcpy(request_copy, data, size);

    /* First call: first-chunk path (send_info->chunk_in_use == false). */
    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        (libspdm_context_t *)spdm_context,
        size, request_copy,
        &response_size, response);

    /* Oracle: a successful or error response must not overflow the provided
     * response buffer.  Any correct implementation must respect the
     * response_size it was handed. */
    if (response_size > sizeof(response)) {
        fprintf(stderr,
                "[oracle:resp_size] chunk_send response_size %zu exceeds buffer %zu\n",
                response_size, (size_t)sizeof(response));
        abort();
    }

    /* NEW ROUTE: re-enter the responder with the SAME buffer to drive the
     * subsequent-chunk path (send_info->chunk_in_use == true), which the
     * reference harness only reaches via its multi-chunk loop with
     * freshly advanced pointers.  Here we re-feed the full buffer so the
     * "not first chunk" branch of libspdm_get_response_chunk_send runs. */
    if (status == LIBSPDM_STATUS_SUCCESS &&
        size >= sizeof(spdm_chunk_send_request_t)) {
        size_t second_size = size;
        uint8_t *second = (uint8_t *)malloc(second_size);
        if (second != NULL) {
            memcpy(second, data, second_size);
            /* bump chunk_seq_no so subsequent-chunk validation is exercised */
            spdm_chunk_send_request_t *req =
                (spdm_chunk_send_request_t *)second;
            req->chunk_seq_no = 1;
            response_size = sizeof(response);
            (void)libspdm_get_response_chunk_send(
                (libspdm_context_t *)spdm_context,
                second_size, second,
                &response_size, response);
            if (response_size > sizeof(response)) {
                fprintf(stderr,
                        "[oracle:resp_size2] re-entry response_size %zu exceeds buffer %zu\n",
                        response_size, (size_t)sizeof(response));
                abort();
            }
            free(second);
        }
    }

    /* NEW ROUTE: exercise libspdm_get_data, which itself calls
     * libspdm_copy_mem, to read back state mutated by the chunk-send path. */
    {
        libspdm_data_parameter_t parameter;
        uint32_t out_flags = 0;
        size_t out_size = sizeof(out_flags);
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        (void)libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                               &parameter, &out_flags, &out_size);
    }

    free(request_copy);
    free(scratch_buffer);
    free(spdm_context);
    return 0;
}