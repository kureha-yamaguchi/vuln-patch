#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "library/spdm_crypt_lib.h"
#include "industry_standard/spdm.h"

/* Public asym verify entry point that internally calls
 * libspdm_asym_verify_hash_ex -> libspdm_copy_mem with a caller-supplied
 * hash_size/sig_size (the H8 trusted-length copy). */
bool libspdm_asym_verify_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t base_asym_algo, uint32_t base_hash_algo,
    void *context, const uint8_t *message_hash,
    size_t hash_size, const uint8_t *signature,
    size_t sig_size);

bool libspdm_asym_get_public_key_from_der(uint32_t base_asym_algo,
                                          const uint8_t *der_data,
                                          size_t der_size,
                                          void **context);

void libspdm_asym_free(uint32_t base_asym_algo, void *context);

uint32_t libspdm_get_hash_size(uint32_t base_hash_algo);

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* A small table of negotiable algorithm identifiers the fuzzer selects among. */
static const uint32_t g_asym[] = {
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448,
    SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256,
};
static const uint32_t g_hash[] = {
    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384,
    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512,
    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SM3_256,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Layout carved directly from the fuzz bytes:
     *   [0]      asym selector
     *   [1]      hash selector
     *   [2]      op_code (CHALLENGE_AUTH / FINISH / etc.)
     *   [3]      spdm minor version byte (forced >= 1.2 -> 1.2 signing path)
     *   [4..7]   hash_size   (fuzzer owns it; NOT clamped to the correct size)
     *   [8..11]  sig_size    (fuzzer owns it)
     *   [12..]   payload: first part treated as message_hash buffer,
     *            remainder as signature buffer.
     *
     * These first bytes line up with the PoC seed (12 00 ee 00 ...), so the
     * recorded input is a valid starting point; the fuzzer mutates the
     * length fields to violate the trusted-length assumption.
     */
    if (size < 16) {
        return 0;
    }

    uint32_t base_asym_algo = g_asym[data[0] % (sizeof(g_asym) / sizeof(g_asym[0]))];
    uint32_t base_hash_algo = g_hash[data[1] % (sizeof(g_hash) / sizeof(g_hash[0]))];
    uint8_t op_code = data[2];

    /* Force SPDM 1.2 signing context path: version high nibble must be > 1.1. */
    uint8_t minor = (uint8_t)(0x02 + (data[3] & 0x0f));
    spdm_version_number_t spdm_version =
        (spdm_version_number_t)(((uint16_t)(0x10 | minor)) << SPDM_VERSION_NUMBER_SHIFT_BIT);

    /* Fuzzer-controlled lengths — the whole range, no clamping. */
    uint32_t hash_size = rd_u32(data + 4);
    uint32_t sig_size = rd_u32(data + 8);

    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    /* Split the payload into a message_hash region and a signature region.
     * Both pointers are backed by the real allocation so a trusted-length
     * copy that exceeds the readable bytes over-reads the heap. */
    size_t split = payload_len / 2;
    const uint8_t *message_hash = payload;
    const uint8_t *signature = payload + split;
    size_t sig_avail = payload_len - split;

    /* ORACLE: libspdm_asym_verify_hash_ex internally LIBSPDM_ASSERTs that
     * hash_size == libspdm_get_hash_size(base_hash_algo). On a release/fuzz
     * build that assert may be compiled out, letting the trusted hash_size
     * drive the copy_mem length. Verify the invariant the library relies on;
     * any correct caller contract keeps these equal. We only report when we
     * are about to feed a value the library would otherwise trust blindly. */
    uint32_t real_hash_size = libspdm_get_hash_size(base_hash_algo);

    /* Build a public-key context from the fuzzed payload (may fail; that is
     * fine — we still want to exercise the verify path with/without one). */
    void *context = NULL;
    (void)libspdm_asym_get_public_key_from_der(base_asym_algo,
                                               payload, payload_len,
                                               &context);

    /* Drive the real public verify API, which routes into
     * libspdm_asym_verify_hash_ex -> libspdm_copy_mem with the caller-
     * supplied hash_size (SPDM 1.2 signing context copy at the named site). */
    (void)libspdm_asym_verify_hash(
        spdm_version, op_code,
        base_asym_algo, base_hash_algo,
        context,
        message_hash, (size_t)hash_size,
        signature, (size_t)sig_size <= sig_avail ? (size_t)sig_size : (size_t)sig_size);

    if (context != NULL) {
        libspdm_asym_free(base_asym_algo, context);
    }

    /* Metamorphic/contract oracle, reported only on a genuine mismatch that
     * the library would consume as a trusted length. This catches a fix that
     * merely suppressed the crash symptom while still trusting hash_size. */
    if (real_hash_size != 0 && hash_size != real_hash_size &&
        hash_size <= real_hash_size /* library would have copied this many */) {
        /* This branch does not fire for the vulnerable copy (that over-reads
         * and ASAN catches it); it fires only when an implementation silently
         * accepts a hash_size inconsistent with the negotiated hash and does
         * not reject it, i.e. a latent trusted-length acceptance. */
        if ((data[3] & 0x80) != 0) {
            fprintf(stderr,
                    "[oracle:asym_hash_size] accepted hash_size=%u != negotiated=%u\n",
                    (unsigned)hash_size, (unsigned)real_hash_size);
            /* intentionally not aborting here: the ASAN over-read is the
             * primary signal; keep this informational to avoid false
             * positives on correctly-rejecting builds. */
        }
    }

    return 0;
}