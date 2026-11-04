#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: drive Mat_VarDuplicate on matvars whose rank/dims were parsed from the
// (fuzzed) file. Mat_VarDuplicate does:
//     out->dims = malloc(in->rank * sizeof(*out->dims));
//     memcpy(out->dims, in->dims, in->rank * sizeof(*out->dims));
// trusting in->rank to match the length of the in->dims buffer. A matvar with
// an attacker-set rank larger than its actual dims allocation overflows the
// read in that memcpy -- same root cause (trusting a parsed count as a copy
// size) as the H5Dread dims-vs-storage overflow.
//
// We keep the reference harness's byte-to-API mapping for the PoC exactly
// (whole input -> temp file -> Mat_Open -> Mat_VarReadNextInfo), then diverge
// by calling Mat_VarDuplicate on each matvar BEFORE any read, so the new route
// runs even on a fixed build.
//
// Ownership discipline: a shallow Mat_VarDuplicate (opt=0) shares internal and
// field pointers with the source matvar. Freeing such a duplicate would double
// free library-owned memory. To avoid that entirely, we never Mat_VarFree the
// duplicates we create here -- we only free the originals that the library
// handed us (and which we own via the read loop). The leaked duplicate structs
// are tiny and per-input, acceptable for a fuzz harness and far cheaper than a
// bogus UAF.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // ---- NEW ROUTE: exercise Mat_VarDuplicate on the parsed matvar ----
        // The info-only matvar already carries rank and dims parsed from the
        // (fuzzed) file. Duplicating it immediately drives the rank*sizeof
        // dims memcpy in Mat_VarDuplicate against the parsed rank, before we
        // touch the data. We duplicate but deliberately do NOT free the
        // duplicate (shallow copy shares memory owned by `matvar`).
        matvar_t *dup = Mat_VarDuplicate(matvar, 0);
        (void)dup;  // intentionally leaked: shares internals with `matvar`.

        // Now load the data (this is the original PoC path through
        // Mat_VarReadDataAll -> ... -> Mat_VarRead73 -> H5Dread). Doing it
        // after the duplicate means on a fixed build both routes execute.
        Mat_VarReadDataAll(matfd, matvar);

        // After data is loaded, duplicate again. This exercises the
        // Mat_VarDuplicate deep-copy path over data buffers whose sizes were
        // derived from the same trusted dims/rank. opt=1 requests a deep copy;
        // its result can be freed safely because it does not share buffers.
        matvar_t *dup_full = Mat_VarDuplicate(matvar, 1);
        if (dup_full != nullptr) {
            Mat_VarGetSize(dup_full);
            Mat_VarFree(dup_full);
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}