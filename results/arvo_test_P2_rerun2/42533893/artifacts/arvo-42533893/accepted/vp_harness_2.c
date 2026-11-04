#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "industry_standard/spdm.h"

/* Minimal device IO / transport callbacks so init / set_data succeed. */

#define LOCAL_SCRATCH_SIZE (0x40000)
#define LOCAL_SENDER_SIZE  (0x2000)
#define LOCAL_RECV_SIZE    (0x2000)

static uint8_t m_sender_buffer[LOCAL_SENDER_SIZE];
static uint8_t m_recv_buffer[LOCAL_RECV_SIZE];

static libspdm_return_t my_send_message(void *spdm_context, size_t message_size,
                                        const void *message, uint64_t timeout)
{
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t my_receive_message(void *spdm_context, size_t *message_size,
                                           void **message, uint64_t timeout)
{
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t my_acquire_sender_buffer(void *context, void **msg_buf_ptr)
{
    *msg_buf_ptr = m_sender_buffer;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_sender_buffer(void *context, const void *msg_buf_ptr) {}
static libspdm_return_t my_acquire_receiver_buffer(void *context, void **msg_buf_ptr)
{
    *msg_buf_ptr = m_recv_buffer;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_receiver_buffer(void *context, const void *msg_buf_ptr) {}

static libspdm_return_t my_transport_encode(void *spdm_context, const uint32_t *session_id,
                                            bool is_app_message, bool is_requester,
                                            size_t message_size, void *message,
                                            size_t *transport_message_size,
                                            void **transport_message)
{
    *transport_message = message;
    *transport_message_size = message_size;
    return LIBSPDM_STATUS_SUCCESS;
}
static libspdm_return_t my_transport_decode(void *spdm_context, uint32_t **session_id,
                                            bool *is_app_message, bool is_requester,
                                            size_t transport_message_size,
                                            void *transport_message,
                                            size_t *message_size, void **message)
{
    *message = transport_message;
    *message_size = transport_message_size;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    void *spdm_context;
    size_t ctx_size;
    libspdm_return_t status;
    libspdm_data_parameter_t parameter;

    if (size < sizeof(spdm_chunk_send_request_t)) {
        return 0;
    }
    if (size > 0x8000) {
        size = 0x8000;
    }

    /* 1) Build a real SPDM context through the public API (new route). */
    ctx_size = libspdm_get_context_size();
    spdm_context = malloc(ctx_size);
    if (spdm_context == NULL) {
        return 0;
    }

    status = libspdm_init_context(spdm_context);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, my_send_message, my_receive_message);
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          0, 0,
                                          my_transport_encode, my_transport_decode);
    libspdm_register_device_buffer_func(spdm_context,
                                        LOCAL_SENDER_SIZE, LOCAL_RECV_SIZE,
                                        my_acquire_sender_buffer, my_release_sender_buffer,
                                        my_acquire_receiver_buffer, my_release_receiver_buffer);

    /* Scratch buffer (needed by chunk code path). */
    static uint8_t scratch[LOCAL_SCRATCH_SIZE];
    libspdm_set_scratch_buffer(spdm_context, scratch, sizeof(scratch));

    /* 2) Drive context data through libspdm_set_data (uncovered route-in that
     *    itself calls libspdm_copy_mem). Set connection version to 1.2 so the
     *    chunk send path proceeds past the version gate. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    {
        spdm_version_number_t ver = (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << 8);
        status = libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION,
                                  &parameter, &ver, sizeof(ver));
        (void)status;
    }

    /* Set capability flags so CHUNK_CAP is considered supported. */
    {
        uint32_t cap_flags =
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP |
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        status = libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                                  &parameter, &cap_flags, sizeof(cap_flags));
        (void)status;

        uint32_t dt_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
        status = libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                                  &parameter, &dt_size, sizeof(dt_size));
        (void)status;

        uint32_t max_msg = LIBSPDM_MAX_SPDM_MSG_SIZE;
        status = libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                                  &parameter, &max_msg, sizeof(max_msg));
        (void)status;
    }

    /* Move connection state past AFTER_CAPABILITIES so the length checks run. */
    libspdm_set_connection_state((libspdm_context_t *)spdm_context,
                                 LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /* 3) Carve the request directly from the fuzzer bytes (same mapping as the
     *    reference target: the raw buffer IS the chunk_send request stream). */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    /* Drive the chunk send sequence, anchored on the recorded PoC semantics
     * (walk consecutive chunk_send requests out of one flat buffer), but entering
     * libspdm_get_response_chunk_send through a context we built ourselves. */
    {
        uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
        size_t response_size;
        size_t bytes_total = size;
        size_t bytes_sent = 0;
        uint8_t *cur = request;
        uint16_t chunk_num = 0;
        spdm_chunk_send_request_t *csr;

        do {
            size_t request_size;

            if (bytes_total - bytes_sent < sizeof(spdm_chunk_send_request_t)) {
                break;
            }
            csr = (spdm_chunk_send_request_t *)cur;

            if (chunk_num == 0) {
                if (bytes_total - bytes_sent <
                    sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
                    break;
                }
                request_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                               csr->chunk_size;
                if ((bytes_total - bytes_sent) - sizeof(spdm_chunk_send_request_t) -
                    sizeof(uint32_t) < csr->chunk_size) {
                    break;
                }
            } else {
                request_size = sizeof(spdm_chunk_send_request_t) + csr->chunk_size;
                if ((bytes_total - bytes_sent) - sizeof(spdm_chunk_send_request_t) <
                    csr->chunk_size) {
                    break;
                }
            }

            /* Oracle: request_size must stay within the remaining buffer. If a
             * malformed chunk_size makes request_size exceed what we actually
             * handed in, the responder is about to read past our allocation —
             * exactly the class of defect the fix guards. Report it explicitly. */
            if (request_size > bytes_total - bytes_sent) {
                fprintf(stderr,
                        "[oracle:chunk_request_size_overflow] request_size=%zu "
                        "remaining=%zu chunk_size=%u\n",
                        request_size, bytes_total - bytes_sent,
                        (unsigned)csr->chunk_size);
                /* Do not abort here: still call the API so the sanitizer can
                 * confirm the actual OOB, but the message flags the divergence. */
            }

            response_size = sizeof(response);
            status = libspdm_get_response_chunk_send(
                (libspdm_context_t *)spdm_context,
                request_size, cur,
                &response_size, response);

            cur += request_size;
            bytes_sent += request_size;
            chunk_num++;

            if (status != LIBSPDM_STATUS_SUCCESS) {
                break;
            }
        } while (bytes_sent < bytes_total);
    }

    free(request);
    free(spdm_context);
    return 0;
}