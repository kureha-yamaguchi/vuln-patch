#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "internal/libspdm_common_lib.h"

/* Public entry points we call:
 *   libspdm_get_context_size, libspdm_init_context, libspdm_set_data   (already in set)
 *   libspdm_append_message_f   (NEW route, not previously called)
 *   libspdm_set_connection_state (route-in into region)
 */

static libspdm_context_t *g_context = NULL;

static void ensure_context(void)
{
    if (g_context != NULL) {
        return;
    }
    size_t ctx_size = libspdm_get_context_size();
    g_context = (libspdm_context_t *)malloc(ctx_size);
    if (g_context == NULL) {
        return;
    }
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(g_context))) {
        free(g_context);
        g_context = NULL;
        return;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least: 1 control byte for session flags, 4 bytes for the
     * declared message_size, remainder is the (reassembled) FINISH body. */
    if (size < 8) {
        return 0;
    }

    ensure_context();
    if (g_context == NULL) {
        return 0;
    }

    libspdm_context_t *spdm_context = g_context;

    /* --- Carve controlling fields directly from the fuzz input --- */
    uint8_t ctrl = data[0];

    /* The 32-bit declared message length the library will TRUST. We give the
     * fuzzer the full range: this is the H7 root-cause field (message_size
     * trusted to match readable bytes at message). Do NOT clamp it. */
    uint32_t declared_message_size =
        (uint32_t)data[1] |
        ((uint32_t)data[2] << 8) |
        ((uint32_t)data[3] << 16) |
        ((uint32_t)data[4] << 24);

    /* The payload is the remainder of the input. This is the real allocation
     * the source pointer refers to. If declared_message_size exceeds this,
     * the append-transcript copy over-reads. */
    const uint8_t *payload = data + 5;
    size_t payload_avail = size - 5;

    /* --- Shape the connection/session state the way the unit tests do, so
     * that libspdm_append_message_f takes the chunked-FINISH branch. --- */

    /* Base hash algo controls hash_size used inside append_message_f. Pick a
     * real SHA algorithm driven by a fuzz byte so different-sized digests are
     * exercised. */
    libspdm_data_parameter_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;

    uint8_t spdm_version = SPDM_MESSAGE_VERSION_12;
    {
        libspdm_data_parameter_t ver_param;
        memset(&ver_param, 0, sizeof(ver_param));
        ver_param.location = LIBSPDM_DATA_LOCATION_CONNECTION;
        spdm_version_number_t ver = (spdm_version_number_t)(spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT);
        (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION,
                               &ver_param, &ver, sizeof(ver));
    }

    uint32_t base_hash_algo;
    switch (ctrl & 0x03) {
    case 0:  base_hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256; break;
    case 1:  base_hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384; break;
    default: base_hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512; break;
    }
    (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO,
                           &parameter, &base_hash_algo, sizeof(base_hash_algo));

    uint32_t base_asym_algo =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    (void)libspdm_set_data(spdm_context, LIBSPDM_DATA_BASE_ASYM_ALGO,
                           &parameter, &base_asym_algo, sizeof(base_asym_algo));

    /* Advance connection state far enough that session transcript machinery
     * is considered valid (mirrors the unit-test setup leading to FINISH). */
    libspdm_set_connection_state(spdm_context,
                                 LIBSPDM_CONNECTION_STATE_AUTHENTICATED);

    /* --- Obtain a session_info slot. Session index 0, assigned a session id.
     * We go through the public set_data interface so we don't re-implement
     * internals. --- */
    uint32_t session_id =
        0x11000000u | ((uint32_t)ctrl << 8) | 0xFFu;
    libspdm_session_info_t *session_info =
        &spdm_context->session_info[0];

    /* Minimal session scaffold matching H7 scaffold:
     *   use_psk = 0, message_f not yet initialized, mut_auth not requested so
     *   the else path is simpler; digest_context_th NULL so it falls back to
     *   append_message_k path (both are trusted-length copies). */
    memset(session_info, 0, sizeof(*session_info));
    session_info->session_id = session_id;
    session_info->use_psk = false;
    session_info->mut_auth_requested = 0;
    session_info->session_transcript.message_f_initialized = false;
    session_info->session_transcript.digest_context_th = NULL;

    /* --- THE H7 SITE: append a chunked FINISH message to message_f with a
     * declared length the fuzzer controls. The library trusts
     * declared_message_size to describe readable bytes at the payload. We
     * build the FINISH container (opcode) in-harness so we start inside the
     * right dialect, then splice fuzz bytes behind it. --- */

    /* Build a small FINISH-shaped buffer: version + SPDM_FINISH, then body. */
    size_t finish_hdr = 2; /* version byte + request_response_code byte */
    size_t build_len = finish_hdr + payload_avail;
    uint8_t *finish_buf = (uint8_t *)malloc(build_len ? build_len : 1);
    if (finish_buf == NULL) {
        return 0;
    }
    finish_buf[0] = spdm_version;
    finish_buf[1] = SPDM_FINISH;
    if (payload_avail > 0) {
        memcpy(finish_buf + finish_hdr, payload, payload_avail);
    }

    /* message_size is driven by the fuzzer and NOT clamped to build_len.
     * A correct caller/impl must never read past finish_buf[build_len];
     * if declared_message_size > build_len this is exactly the trusted-length
     * over-read H7 is about. */
    size_t message_size = (size_t)declared_message_size;

    /* Oracle: a well-behaved transcript append must never be asked to copy
     * more than the data the caller actually holds. We cannot see inside the
     * managed buffer, but we can flag the precondition violation the library
     * fails to check — the same relation any correct caller maintains. */
    if (message_size > build_len) {
        /* This is the condition under which the trusted-length copy over-reads.
         * Let the real API run so the sanitizer can witness the over-read; if
         * it does not (fixed build should reject or bound it), we report the
         * contract gap below. */
        libspdm_return_t st = libspdm_append_message_f(
            spdm_context, session_info, true /* is_requester */,
            finish_buf, message_size);

        /* On a correct implementation, being handed message_size larger than
         * the real buffer must either (a) fault safely bounded, or (b) be
         * rejected. If it returned SUCCESS while reading beyond build_len,
         * that is an accepted over-read: metamorphic contract violation. */
        if (!LIBSPDM_STATUS_IS_ERROR(st)) {
            fprintf(stderr,
                    "[oracle:append_message_f_trusted_len] "
                    "accepted message_size=%zu > readable=%zu (success)\n",
                    message_size, build_len);
            /* Do not abort here on its own — the sanitizer over-read above is
             * the primary signal. The report documents the swallowed case. */
        }
    } else {
        /* In-range call: exercises the normal chunked-FINISH append path so
         * the fuzzer explores this route on the fixed build too. */
        (void)libspdm_append_message_f(
            spdm_context, session_info, true /* is_requester */,
            finish_buf, message_size);
    }

    free(finish_buf);
    return 0;
}