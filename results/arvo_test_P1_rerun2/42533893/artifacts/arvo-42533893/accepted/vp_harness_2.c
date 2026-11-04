#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "internal/libspdm_responder_lib.h"

/* Mirrors the libspdm toolchain fuzz harness: input is copied into a
 * fixed-size zeroed test buffer which is then walked as CHUNK_SEND requests. */
#define H_TEST_BUF_SIZE   0x1200
#define H_MAX_MSG_SIZE    0x2000
#define H_XPORT_HDR       64
#define H_XPORT_TAIL      64
#define H_DEV_BUF_SIZE    (H_MAX_MSG_SIZE + H_XPORT_HDR + H_XPORT_TAIL)

static uint8_t g_sender_buf[H_DEV_BUF_SIZE];
static uint8_t g_receiver_buf[H_DEV_BUF_SIZE];

/* Callbacks are registered but never invoked on the CHUNK_SEND path. */
static int dummy_io(void) { return 0; }
static int dummy_xport(void) { return 0; }
static int acq_sender(void *ctx, void **p) { (void)ctx; *p = g_sender_buf; return 0; }
static void rel_sender(void *ctx, const void *p) { (void)ctx; (void)p; }
static int acq_receiver(void *ctx, void **p) { (void)ctx; *p = g_receiver_buf; return 0; }
static void rel_receiver(void *ctx, const void *p) { (void)ctx; (void)p; }

static uint8_t g_response[H_MAX_MSG_SIZE];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    void *ctx_mem;
    libspdm_context_t *spdm_context;
    void *scratch;
    size_t scratch_size;
    uint8_t *test_buffer;
    size_t bytes_total, bytes_sent;
    uint8_t *request;
    uint16_t chunk_num;
    libspdm_data_parameter_t param;
    libspdm_return_t status;

    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }

    ctx_mem = calloc(1, libspdm_get_context_size());
    if (ctx_mem == NULL) {
        return 0;
    }
    spdm_context = (libspdm_context_t *)ctx_mem;
    libspdm_init_context(spdm_context);

    libspdm_register_device_io_func(spdm_context,
                                    (libspdm_device_send_message_func)dummy_io,
                                    (libspdm_device_receive_message_func)dummy_io);
    /* New route: device buffer registration sizes the scratch layout. */
    libspdm_register_device_buffer_func(spdm_context,
                                        H_DEV_BUF_SIZE, H_DEV_BUF_SIZE,
                                        (libspdm_device_acquire_sender_buffer_func)acq_sender,
                                        (libspdm_device_release_sender_buffer_func)rel_sender,
                                        (libspdm_device_acquire_receiver_buffer_func)acq_receiver,
                                        (libspdm_device_release_receiver_buffer_func)rel_receiver);
    libspdm_register_transport_layer_func(spdm_context, H_MAX_MSG_SIZE,
                                          H_XPORT_HDR, H_XPORT_TAIL,
                                          (libspdm_transport_encode_message_func)dummy_xport,
                                          (libspdm_transport_decode_message_func)dummy_xport);

    scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    scratch = calloc(1, scratch_size ? scratch_size : 1);
    if (scratch == NULL) {
        free(ctx_mem);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);

    /* New route: drive negotiated state through the public libspdm_set_data API
     * instead of poking struct fields. */
    {
        spdm_version_number_t ver =
            (spdm_version_number_t)(SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
        uint32_t req_flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
        uint32_t rsp_flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        uint32_t dts = H_TEST_BUF_SIZE + 16;
        uint32_t max_msg = H_MAX_MSG_SIZE;
        libspdm_connection_state_t cs = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        libspdm_connection_state_t cs_rd;
        size_t rd_size;

        memset(&param, 0, sizeof(param));
        param.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &param, &ver, sizeof(ver));
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &param,
                         &req_flags, sizeof(req_flags));
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CONNECTION_STATE, &param, &cs, sizeof(cs));

        memset(&param, 0, sizeof(param));
        param.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &param,
                         &rsp_flags, sizeof(rsp_flags));
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE, &param,
                         &dts, sizeof(dts));
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE, &param,
                         &max_msg, sizeof(max_msg));

        /* Backstop for fields visible in the responder code. */
        spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        spdm_context->local_context.capability.max_spdm_msg_size = H_MAX_MSG_SIZE;

        /* Read back through libspdm_get_data; if it succeeds it must agree. */
        memset(&param, 0, sizeof(param));
        param.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        cs_rd = 0;
        rd_size = sizeof(cs_rd);
        if (libspdm_get_data(spdm_context, LIBSPDM_DATA_CONNECTION_STATE, &param,
                             &cs_rd, &rd_size) == LIBSPDM_STATUS_SUCCESS) {
            if (rd_size == sizeof(cs_rd) && cs_rd != LIBSPDM_CONNECTION_STATE_NEGOTIATED) {
                fprintf(stderr, "[oracle:conn_state] get_data disagrees with set_data\n");
                abort();
            }
        }
    }

    /* Same bytes->buffer mapping as the libspdm toolchain harness. */
    test_buffer = (uint8_t *)calloc(1, H_TEST_BUF_SIZE);
    if (test_buffer == NULL) {
        free(scratch);
        free(ctx_mem);
        return 0;
    }
    memcpy(test_buffer, data, size > H_TEST_BUF_SIZE ? H_TEST_BUF_SIZE : size);
    bytes_total = H_TEST_BUF_SIZE;

    chunk_num = 0;
    bytes_sent = 0;
    request = test_buffer;

    do {
        spdm_chunk_send_request_t *chunk_send_request;
        spdm_message_header_t *hdr;
        size_t request_size;
        size_t response_size;

        chunk_send_request = (spdm_chunk_send_request_t *)request;
        if (chunk_num == 0) {
            request_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) +
                           chunk_send_request->chunk_size;
            if (chunk_send_request->chunk_size > bytes_total) break;
            if (chunk_send_request->chunk_size >
                (request_size - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t)) ||
                chunk_send_request->chunk_size == 0) break;
            hdr = (spdm_message_header_t *)(((uint8_t *)(chunk_send_request + 1)) +
                                            sizeof(uint32_t));
            if (hdr->request_response_code == SPDM_RESPOND_IF_READY) break;
            spdm_context->local_context.capability.data_transfer_size =
                chunk_send_request->chunk_size + sizeof(spdm_chunk_send_request_t) +
                sizeof(uint32_t);
        } else {
            request_size = sizeof(spdm_chunk_send_request_t) + chunk_send_request->chunk_size;
            if (chunk_send_request->chunk_size > bytes_total) break;
            if (chunk_send_request->chunk_size >
                (request_size - sizeof(spdm_chunk_send_request_t) - bytes_sent) ||
                chunk_send_request->chunk_size == 0) break;
            hdr = (spdm_message_header_t *)((uint8_t *)(chunk_send_request + 1));
            if (hdr->request_response_code == SPDM_RESPOND_IF_READY) break;
            spdm_context->local_context.capability.data_transfer_size =
                chunk_send_request->chunk_size + sizeof(spdm_chunk_send_request_t);
            if (bytes_total - bytes_sent == chunk_send_request->chunk_size) {
                chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        response_size = sizeof(g_response);
        status = libspdm_get_response_chunk_send(spdm_context, request_size, request,
                                                 &response_size, g_response);

        if (response_size > sizeof(g_response)) {
            fprintf(stderr, "[oracle:rsp_size] response_size %zu exceeds buffer %zu\n",
                    response_size, sizeof(g_response));
            abort();
        }

        request += request_size;
        bytes_sent += request_size;
        chunk_num++;

        if (status != LIBSPDM_STATUS_SUCCESS) break;
    } while (bytes_sent < bytes_total);

    free(test_buffer);
    free(scratch);
    free(ctx_mem);
    return 0;
}