#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>
#include "spdm_unit_test.h"

void libspdm_test_responder_chunk_send_ack_rsp_case12(void **state);
void libspdm_test_responder_chunk_send_ack_rsp_case18(void **state);
void libspdm_test_responder_chunk_send_ack_setup_algo_state(
    libspdm_context_t *spdm_context);

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    libspdm_test_context_t fixture;
    spdm_chunk_send_request_t *request;
    uint8_t *variant;
    uint8_t *anchor;
    uint32_t chunk_size;
    uint32_t large_message_size;
    size_t header_size;
    size_t variant_size;
    void *state;

    if (!initialized) {
        int argc = 1;
        char *argv[] = { (char *)"libspdm-fuzzer", NULL };
        char **argv_ptr = argv;
        FuzzerInitialize(&argc, &argv_ptr);
        initialized = 1;
    }

    if (size < 16 || size > 16384) {
        return 0;
    }

    header_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);
    if (header_size > SIZE_MAX - (size - 16)) {
        return 0;
    }
    variant_size = header_size + (size - 16);

    variant = malloc(variant_size);
    anchor = malloc(size);
    if (variant == NULL || anchor == NULL) {
        free(variant);
        free(anchor);
        return 0;
    }

    /* Preserve the recorded input, unchanged, for the anchored call. */
    memcpy(anchor, data, size);

    /*
     * Build a CHUNK_SEND request while retaining the seed's length and
     * control fields without bounding the advertised size by the payload.
     */
    memset(variant, 0, header_size);
    request = (spdm_chunk_send_request_t *)variant;
    request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    request->header.request_response_code = SPDM_CHUNK_SEND;
    request->header.param1 = data[6];
    request->header.param2 = data[7];
    request->chunk_seq_no = (uint16_t)data[4] |
                            ((uint16_t)data[5] << 8);

    chunk_size = read_le32(data + 8);
    request->chunk_size = chunk_size;
    large_message_size = chunk_size + (uint32_t)data[12];
    memcpy(variant + sizeof(*request),
           &large_message_size, sizeof(large_message_size));
    memcpy(variant + header_size, data + 16, size - 16);

    memset(&fixture, 0, sizeof(fixture));
    libspdm_setup_test_context(&fixture);
    fixture.test_buffer = variant;
    fixture.test_buffer_size = variant_size;

    state = NULL;
    if (libspdm_unit_test_group_setup(&state) == 0 && state != NULL) {
        libspdm_test_responder_chunk_send_ack_setup_algo_state(
            fixture.spdm_context);
        libspdm_test_responder_chunk_send_ack_rsp_case12(&state);
        libspdm_unit_test_group_teardown(&state);
    }

    /* Exercise a distinct responder CHUNK_SEND caller before the anchor. */
    state = NULL;
    if (libspdm_unit_test_group_setup(&state) == 0 && state != NULL) {
        libspdm_test_responder_chunk_send_ack_setup_algo_state(
            fixture.spdm_context);
        libspdm_test_responder_chunk_send_ack_rsp_case18(&state);
        libspdm_unit_test_group_teardown(&state);
    }

    FuzzerTestOneInput(anchor, size);

    free(anchor);
    free(variant);
    return 0;
}