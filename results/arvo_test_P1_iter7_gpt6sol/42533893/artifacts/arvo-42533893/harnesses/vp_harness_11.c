#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>

/*
 * The responder test fixture is passed through the unit-test setup API.
 * Keep extra storage for fixture-private fields beyond the three fields
 * used here.
 */
typedef struct {
    void *spdm_context;
    void *test_buffer;
    size_t test_buffer_size;
    uint8_t fixture_storage[8192];
} libspdm_test_context_t;

void libspdm_setup_test_context(libspdm_test_context_t *spdm_test_context);
int libspdm_unit_test_group_setup(void **state);
int libspdm_unit_test_group_teardown(void **state);
void libspdm_test_responder_chunk_send_ack_setup_algo_state(void *spdm_context);
void libspdm_test_responder_chunk_send_ack_rsp_case3(void **state);
void libspdm_test_responder_chunk_send_ack_rsp_case12(void **state);
void libspdm_run_test_harness(void *test_buffer, size_t test_buffer_size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    libspdm_test_context_t fixture;
    uint8_t *variant;
    uint8_t *case12_request;
    void *state;

    if (!initialized) {
        int argc = 1;
        char *arguments[] = { (char *)"libspdm", NULL };
        char **argv = arguments;
        FuzzerInitialize(&argc, &argv);
        initialized = 1;
    }

    if (size < 16 || size > 65536) {
        return 0;
    }

    variant = malloc(size);
    case12_request = malloc(size);
    if (variant == NULL || case12_request == NULL) {
        free(variant);
        free(case12_request);
        return 0;
    }

    /*
     * A separate CHUNK_SEND route: fix only the protocol discriminator and
     * reserved byte. Sequence, last-chunk control, advertised chunk size,
     * large-message size and actual payload still come from the input.
     */
    memcpy(variant, data, size);
    variant[0] = 0x12;
    variant[1] = 0x00;
    variant[2] = 0xee;
    variant[7] = 0x00;

    memset(&fixture, 0, sizeof(fixture));
    fixture.test_buffer = variant;
    fixture.test_buffer_size = size;
    libspdm_setup_test_context(&fixture);
    state = NULL;
    if (libspdm_unit_test_group_setup(&state) == 0) {
        if (state != NULL && fixture.spdm_context != NULL) {
            libspdm_test_responder_chunk_send_ack_setup_algo_state(
                fixture.spdm_context);
            libspdm_test_responder_chunk_send_ack_rsp_case3(&state);
        }
        libspdm_unit_test_group_teardown(&state);
    }

    /* Case12 receives the seed's exact bytes and exact allocation length. */
    memcpy(case12_request, data, size);
    memset(&fixture, 0, sizeof(fixture));
    fixture.test_buffer = case12_request;
    fixture.test_buffer_size = size;
    libspdm_setup_test_context(&fixture);
    state = NULL;
    if (libspdm_unit_test_group_setup(&state) == 0) {
        if (state != NULL && fixture.spdm_context != NULL) {
            libspdm_test_responder_chunk_send_ack_setup_algo_state(
                fixture.spdm_context);
            libspdm_test_responder_chunk_send_ack_rsp_case12(&state);
        }
        libspdm_unit_test_group_teardown(&state);
    }

    free(variant);
    free(case12_request);

    /* Preserve the recorded PoC's original bytes-to-API mapping. */
    libspdm_run_test_harness((void *)data, size);
    return 0;
}