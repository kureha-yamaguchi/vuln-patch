#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"

/* Response function prototype as declared in the responder lib. */
typedef libspdm_return_t (*libspdm_get_spdm_response_func)(
    void *spdm_context, size_t request_size, const void *request,
    size_t *response_size, void *response);

libspdm_get_spdm_response_func libspdm_get_response_func_via_request_code(uint8_t request_code);

#ifndef LIBSPDM_MAX_SPDM_MSG_SIZE
#define LIBSPDM_MAX_SPDM_MSG_SIZE 0x1200
#endif

/* One-time initialised, library-owned context. */
static void *g_spdm_context = NULL;
static void *g_scratch = NULL;

static void setup_context(void)
{
    size_t ctx_size = libspdm_get_context_size();
    g_spdm_context = malloc(ctx_size);
    if (g_spdm_context == NULL) {
        return;
    }
    if (libspdm_init_context(g_spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(g_spdm_context);
        g_spdm_context = NULL;
        return;
    }

    libspdm_data_parameter_t parameter;
    uint32_t u32;
    uint8_t u8;

    /* Negotiate version 1.2 via public set_data. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    {
        spdm_version_number_t ver = (SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
        libspdm_set_data(g_spdm_context, LIBSPDM_DATA_SPDM_VERSION,
                         &parameter, &ver, sizeof(ver));
    }

    /* Responder capabilities: CHUNK_CAP so the chunk-send gate passes. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    u32 = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP |
          SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                     &parameter, &u32, sizeof(u32));

    /* data_transfer_size / max_spdm_msg_size: the only guards the library
     * uses besides request_size. Keep them generous so chunk_size is the
     * field under test. */
    u32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                     &parameter, &u32, sizeof(u32));
    u32 = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
                     &parameter, &u32, sizeof(u32));

    u8 = 0;
    libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CT_EXPONENT,
                     &parameter, &u8, sizeof(u8));

    /* Scratch buffer is required for the chunk large-message assembly. */
    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(g_spdm_context);
    g_scratch = malloc(scratch_size);
    if (g_scratch != NULL) {
        libspdm_set_scratch_buffer(g_spdm_context, g_scratch, scratch_size);
    }

    /* Connection state must be >= AFTER_CAPABILITIES for the handler. */
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    {
        libspdm_connection_state_t state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CONNECTION_STATE,
                         &parameter, &state, sizeof(state));
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        initialized = 1;
        setup_context();
    }
    if (g_spdm_context == NULL) {
        return 0;
    }

    /* Need at least an SPDM message header (4 bytes) for the dispatch. */
    if (size < 4) {
        return 0;
    }

    /* Reset per-input mutable state in the context so repeated inputs do not
     * accumulate chunk-in-use state. We reset the connection state (which the
     * library owns via public API) and clear the response state back to
     * NORMAL via set_data. */
    {
        libspdm_data_parameter_t parameter;
        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_response_state_t rstate = LIBSPDM_RESPONSE_STATE_NORMAL;
        libspdm_set_data(g_spdm_context, LIBSPDM_DATA_RESPONSE_STATE,
                         &parameter, &rstate, sizeof(rstate));

        memset(&parameter, 0, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        libspdm_connection_state_t cstate = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        libspdm_set_data(g_spdm_context, LIBSPDM_DATA_CONNECTION_STATE,
                         &parameter, &cstate, sizeof(cstate));
    }

    /* Build the request container: force the SPDM message header to
     * version 0x12 and opcode 0x85 (CHUNK_SEND), then splice the fuzz bytes
     * into the remaining fields (param1, param2, chunk_seq_no, chunk_size,
     * large_message_size, payload). The fuzzer owns everything after byte 0/1,
     * including the critical chunk_size and large_message_size that the
     * handler only cross-checks against request_size. */
    size_t req_size = size;
    uint8_t *request = (uint8_t *)malloc(req_size);
    if (request == NULL) {
        return 0;
    }
    memcpy(request, data, req_size);

    /* Fix magic bytes so the dispatch takes the CHUNK_SEND branch. The PoC's
     * own first bytes are 12 00 ...; we force byte1 to 0x85 so the recorded
     * seed lands directly in this handler via the dispatch route. */
    request[0] = 0x12;       /* spdm_version */
    request[1] = 0x85;       /* request_response_code = SPDM_CHUNK_SEND */

    uint8_t request_code = request[1];

    /* Route in via the responder dispatch table instead of the direct call:
     * this is the opcode-0x85 path (H4) that the unit-test driver bypasses. */
    libspdm_get_spdm_response_func resp_func =
        libspdm_get_response_func_via_request_code(request_code);

    if (resp_func != NULL) {
        uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
        size_t response_size = sizeof(response);

        /* request_size here equals the real allocation (req_size). This is
         * the accurate-transport case: chunk_size is still only checked
         * against request_size, not against large_message_size, so the
         * scratch-offset arithmetic remains the sole guard. */
        resp_func(g_spdm_context, req_size, request,
                  &response_size, response);
    }

    free(request);
    return 0;
}