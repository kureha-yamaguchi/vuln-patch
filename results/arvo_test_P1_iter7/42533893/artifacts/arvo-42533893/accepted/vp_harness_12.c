#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "industry_standard/spdm.h"

/* ---- minimal device/transport stubs so we open a route the other harnesses don't ---- */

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

static uint8_t g_sender_buf[0x2000];
static uint8_t g_receiver_buf[0x2000];

static libspdm_return_t my_acquire_sender_buffer(void *ctx, void **msg_buf_ptr)
{
    (void)ctx;
    *msg_buf_ptr = g_sender_buf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_sender_buffer(void *ctx, const void *msg_buf_ptr)
{
    (void)ctx; (void)msg_buf_ptr;
}
static libspdm_return_t my_acquire_receiver_buffer(void *ctx, void **msg_buf_ptr)
{
    (void)ctx;
    *msg_buf_ptr = g_receiver_buf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void my_release_receiver_buffer(void *ctx, const void *msg_buf_ptr)
{
    (void)ctx; (void)msg_buf_ptr;
}

static libspdm_return_t my_transport_encode(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    bool is_requester, size_t spdm_message_size, void *spdm_message,
    size_t *transport_message_size, void **transport_message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message;
    (void)is_requester;
    if (*transport_message_size < spdm_message_size) {
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }
    *transport_message = spdm_message;
    *transport_message_size = spdm_message_size;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t my_transport_decode(
    void *spdm_context, uint32_t **session_id, bool *is_app_message,
    bool is_requester, size_t transport_message_size, void *transport_message,
    size_t *spdm_message_size, void **spdm_message)
{
    (void)spdm_context; (void)is_requester;
    *session_id = NULL;
    *is_app_message = false;
    *spdm_message = transport_message;
    *spdm_message_size = transport_message_size;
    return LIBSPDM_STATUS_SUCCESS;
}

static void *g_context;

static void setup_context(void)
{
    size_t context_size = libspdm_get_context_size();
    g_context = malloc(context_size);
    if (g_context == NULL) {
        return;
    }
    libspdm_init_context(g_context);

    /* NEW ROUTE: register device io / transport / buffer funcs -- not done by
       any accepted harness. This drives the dispatch dialect rather than the
       unit-test driver's inflated-request_size dialect. */
    libspdm_register_device_io_func(g_context, my_send_message, my_receive_message);
    libspdm_register_transport_layer_func(
        g_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        0, /* transport header size */
        0, /* transport tail size */
        my_transport_encode,
        my_transport_decode);
    libspdm_register_device_buffer_func(
        g_context,
        sizeof(g_sender_buf),
        sizeof(g_receiver_buf),
        my_acquire_sender_buffer,
        my_release_sender_buffer,
        my_acquire_receiver_buffer,
        my_release_receiver_buffer);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        setup_context();
        inited = 1;
    }
    if (g_context == NULL) {
        return 0;
    }

    libspdm_context_t *spdm_context = (libspdm_context_t *)g_context;

    /* Need at least a chunk_send header for the fields we carve. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }

    /* --- Fresh connection state every run (route-in config) --- */
    libspdm_data_parameter_t parameter;
    uint8_t u8;
    uint32_t u32;

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;

    u8 = SPDM_MESSAGE_VERSION_12;
    spdm_context->connection_info.version = (u8 << SPDM_VERSION_NUMBER_SHIFT_BIT);

    /* local capability flags: CHUNK_CAP as a responder */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;

    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                     &parameter, &u32, sizeof(u32));

    /* connection flags mirrored so is_capabilities_flag_supported passes */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                     &parameter, &u32, sizeof(u32));

    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->chunk_context.get.chunk_in_use = false;
    spdm_context->chunk_context.send.chunk_in_use = false;

    /*
     * Build the request container in the harness: copy the fuzz bytes verbatim
     * (this preserves the PoC's bytes-to-API mapping -- the PoC's own 12 00
     * header lives at offset 0). Then FORCE byte1 to 0x85 (CHUNK_SEND opcode)
     * and byte0 version to 0x12 so the dispatch path selects the chunk-send
     * handler. The fuzzer owns chunk_size, large_message_size and payload.
     */
    size_t req_size = size;
    uint8_t *req = (uint8_t *)malloc(req_size);
    if (req == NULL) {
        return 0;
    }
    memcpy(req, data, req_size);

    spdm_chunk_send_request_t *chdr = (spdm_chunk_send_request_t *)req;
    chdr->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chdr->header.request_response_code = SPDM_CHUNK_SEND; /* 0x85 */

    /*
     * Set local data_transfer_size / max_spdm_msg_size derived from the carved
     * chunk_size so the first-chunk guard (request_size <= data_transfer_size)
     * can be satisfied -- giving libFuzzer full control over whether
     * chunk_size exceeds the real buffer. These are NOT clamped to safe values.
     */
    uint32_t carved_chunk_size = chdr->chunk_size;
    uint32_t carved_large_message_size = *(const uint32_t *)(chdr + 1);

    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;

    u32 = carved_chunk_size + (uint32_t)sizeof(spdm_chunk_send_request_t)
          + (uint32_t)sizeof(uint32_t);
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &u32, sizeof(u32));

    u32 = carved_large_message_size | 0x1; /* keep > 0, fuzzer-controlled */
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &u32, sizeof(u32));

    /*
     * ORACLE (check no sanitizer performs): any correct responder must only
     * copy chunk_size bytes that are actually present in the request buffer.
     * For the first-chunk layout the payload begins after the 12-byte header
     * plus the 4-byte large_message_size. If chunk_size claims more bytes than
     * physically remain in req_size, the handler is about to over-read.
     * We flag the pre-condition that the vulnerable code fails to check and
     * that the dispatch path does not independently guard.
     */
    {
        size_t header_bytes = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);
        if (req_size >= header_bytes) {
            size_t remaining = req_size - header_bytes;
            if ((size_t)carved_chunk_size > remaining
                && (chdr->chunk_seq_no == 0)) {
                /* data_transfer_size was derived from chunk_size, so the
                   library's only guard (request_size <= data_transfer_size)
                   will be tricked exactly as in the original root cause. */
                fprintf(stderr,
                    "[oracle:chunk_size_exceeds_buffer] chunk_size=%u remaining=%zu req_size=%zu\n",
                    carved_chunk_size, remaining, req_size);
                /* Do NOT abort here on the mismatch alone: the point is to let
                   the handler run so the fixed build can demonstrate it now
                   rejects this. The library should either reject or copy safely.
                   We fall through and dispatch. */
            }
        }
    }

    /*
     * Dispatch through the responder opcode->handler table -- the route the
     * unit-test driver never takes. This reaches libspdm_get_response_chunk_send
     * with a request_size equal to the real allocation (req_size), not the
     * inflated sizeof(hdr)+4+chunk_size the fuzz driver used.
     */
    libspdm_get_spdm_response_func response_func;
    response_func = libspdm_get_response_func_via_request_code(SPDM_CHUNK_SEND);

    if (response_func != NULL) {
        uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
        size_t response_size = sizeof(response);
        response_func(spdm_context, req_size, req, &response_size, response);
    }

    free(req);
    return 0;
}