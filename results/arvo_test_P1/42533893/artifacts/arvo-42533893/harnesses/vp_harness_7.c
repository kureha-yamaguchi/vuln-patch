#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* Direct prototype for the responder entry under analysis (not always in the
 * public umbrella header). Matches the definition in the crash report. */
libspdm_return_t libspdm_get_response_chunk_send(
    libspdm_context_t *spdm_context,
    size_t request_size,
    const void *request,
    size_t *response_size,
    void *response);

#ifndef LIBSPDM_MAX_SPDM_MSG_SIZE
#define LIBSPDM_MAX_SPDM_MSG_SIZE 0x1200
#endif

static libspdm_return_t dummy_send(void *spdm_context, size_t message_size,
                                   const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dummy_receive(void *spdm_context, size_t *message_size,
                                      void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a chunk_send request header to do anything meaningful. */
    if (size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
        return 0;
    }

    /* ---- Build an spdm_context from scratch via the public API ---- */
    size_t context_size = libspdm_get_context_size();
    void *spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }
    memset(spdm_context, 0, context_size);

    if (libspdm_init_context(spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, dummy_send, dummy_receive);
    libspdm_register_transport_layer_func(
        spdm_context,
        LIBSPDM_MAX_SPDM_MSG_SIZE,
        0, 0,
        NULL, NULL);

    /* Provide the scratch buffer the responder chunk-send path copies into. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch = NULL;
    if (scratch_size != 0) {
        scratch = malloc(scratch_size);
        if (scratch == NULL) {
            free(spdm_context);
            return 0;
        }
        memset(scratch, 0, scratch_size);
        libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);
    }

    /* ---- Configure connection/version/capabilities through public data API.
     * This is the "route in" that the reference harness does not take:
     * it uses the unit-test setup helper; we drive libspdm_set_data /
     * libspdm_get_data directly to steer the chunk-send gate open. ---- */
    libspdm_data_parameter_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;

    {
        spdm_version_number_t version = 0;
        /* SPDM 1.2 encoded in the major/minor nibble position. */
        version = (SPDM_MESSAGE_VERSION_12) << SPDM_VERSION_NUMBER_SHIFT_BIT;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION,
                         &parameter, &version, sizeof(version));
    }

    {
        uint32_t cap_flags =
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        libspdm_data_parameter_t cap_param;
        memset(&cap_param, 0, sizeof(cap_param));
        cap_param.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                         &cap_param, &cap_flags, sizeof(cap_flags));

        cap_param.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        uint32_t conn_flags =
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                         &cap_param, &conn_flags, sizeof(conn_flags));
    }

    /* Let the fuzzer vary the capability sizing buckets through the first
     * two input bytes, so the dst_len / max_spdm_msg_size guards in
     * libspdm_get_response_chunk_send are exercised against sizes that
     * do NOT line up with the request's own chunk_size field. */
    {
        uint32_t dt_size = 0x40 + (uint32_t)data[0] * 4u;
        uint32_t max_msg = 0x200 + (uint32_t)data[1] * 8u;
        libspdm_data_parameter_t loc_param;
        memset(&loc_param, 0, sizeof(loc_param));
        loc_param.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                         &loc_param, &dt_size, sizeof(dt_size));
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                         &loc_param, &max_msg, sizeof(max_msg));
    }

    /* Advance connection state past AFTER_CAPABILITIES so the gate proceeds. */
    {
        libspdm_data_parameter_t st_param;
        memset(&st_param, 0, sizeof(st_param));
        st_param.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        uint32_t conn_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CONNECTION_STATE,
                         &st_param, &conn_state, sizeof(conn_state));
    }

    /* Read some data back through libspdm_get_data to exercise that route-in
     * function (it also calls libspdm_copy_mem internally on the out path). */
    {
        uint32_t read_back = 0;
        size_t read_size = sizeof(read_back);
        libspdm_data_parameter_t rp;
        memset(&rp, 0, sizeof(rp));
        rp.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                         &rp, &read_back, &read_size);
    }

    /* ---- Anchored call: feed the raw PoC bytes as the chunk-send request,
     * exactly as the reference harness passes test_buffer to the responder
     * (no re-encoding, no length prefix). ---- */
    uint8_t *request = (uint8_t *)malloc(size);
    if (request == NULL) {
        if (scratch) free(scratch);
        free(spdm_context);
        return 0;
    }
    memcpy(request, data, size);

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size = sizeof(response);

    /* First call: this drives the "!send_info->chunk_in_use" branch where
     * large_message_size and chunk_size are taken straight from the request
     * and used to size/copy into the scratch buffer. */
    (void)libspdm_get_response_chunk_send(
        spdm_context, size, request, &response_size, response);

    /* Re-entrant second call: if the first call succeeded and left the
     * send_info->chunk_in_use state set, this drives the continuation
     * (non-first-chunk) copy path — a route the reference loop only reaches
     * after rewriting request_size, exercising it with the same raw bytes. */
    response_size = sizeof(response);
    (void)libspdm_get_response_chunk_send(
        spdm_context, size, request, &response_size, response);

    free(request);
    if (scratch) free(scratch);
    free(spdm_context);
    return 0;
}