#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/MAT7.3 read path crash
// (heap-buffer-overflow@memcpy via Mat_VarRead73 -> H5Dread).
//
// The reference harness drives the file through the generic
//   Mat_VarReadNextInfo -> Mat_VarReadDataAll
// sequence. Here we diverge: we enumerate the directory first with
// Mat_GetDir, then read each variable BY NAME using Mat_VarRead
// (which internally routes through ReadData -> Mat_VarRead73, a
// different entry path than Mat_VarReadDataAll), and we also exercise
// re-entrant / repeated reads and info-vs-data consistency.
//
// The SAME PoC bytes flow into Mat_Open unchanged, so the recorded
// seed still reaches the vulnerable region, but via a different call
// chain (Mat_VarRead instead of Mat_VarReadDataAll), giving a distinct
// stack to the fault. In addition we add tagged oracle checks that fire
// where no sanitizer does: on size/metadata disagreements between the
// info-only read and the full read.

static size_t ProductOfDims(const matvar_t *v) {
    if (v == nullptr || v->dims == nullptr || v->rank <= 0)
        return 0;
    size_t prod = 1;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        // guard against overflow so we don't false-positive
        if (d != 0 && prod > (size_t)(-1) / d) {
            return (size_t)(-1);
        }
        prod *= d;
    }
    return prod;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: write the raw
    // fuzz bytes to a temp file and open it as a MAT file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable names.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Cap iteration to keep each run bounded.
        size_t limit = ndir;
        if (limit > 64) limit = 64;

        for (size_t i = 0; i < limit; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // First get info-only (no data read): exercises
            // Mat_VarReadNextInfo-style metadata parsing.
            Mat_Rewind(matfd);
            matvar_t *info = Mat_VarReadInfo(matfd, name);

            // Now read with data BY NAME. Mat_VarRead routes through
            // ReadData -> Mat_VarRead73 -> H5Dread, which is a
            // different entry path than Mat_VarReadDataAll used by the
            // reference harness.
            Mat_Rewind(matfd);
            matvar_t *full = Mat_VarRead(matfd, name);

            // Oracle: info and full read of the SAME named variable
            // must agree on structural metadata. A disagreement means
            // one of the two parse paths mis-sized the variable - the
            // very class of bug (bad nbytes/dims) that underlies the
            // original overflow, and which no sanitizer flags unless it
            // happens to overrun.
            if (info != nullptr && full != nullptr) {
                if (info->class_type != full->class_type) {
                    fprintf(stderr,
                        "[oracle:class_mismatch] info=%d full=%d for '%s'\n",
                        (int)info->class_type, (int)full->class_type, name);
                    std::abort();
                }
                if (info->rank == full->rank && info->rank > 0 &&
                    info->dims != nullptr && full->dims != nullptr) {
                    for (int d = 0; d < info->rank; d++) {
                        if (info->dims[d] != full->dims[d]) {
                            fprintf(stderr,
                                "[oracle:dims_mismatch] dim %d info=%zu "
                                "full=%zu for '%s'\n",
                                d, (size_t)info->dims[d],
                                (size_t)full->dims[d], name);
                            std::abort();
                        }
                    }
                }
            }

            // Oracle: for a fully-read numeric/char variable with
            // populated data, nbytes must be consistent with
            // dims * element-size. If data is non-null but nbytes is
            // zero while the dimensions imply a non-empty array, the
            // library reported inconsistent sizing - a sibling of the
            // root cause (nbytes computed independently of what was
            // actually allocated/copied).
            if (full != nullptr && full->data != nullptr) {
                size_t nelems = ProductOfDims(full);
                if (nelems > 0 && nelems != (size_t)(-1) &&
                    full->nbytes == 0) {
                    fprintf(stderr,
                        "[oracle:nbytes_zero_with_data] nelems=%zu "
                        "nbytes=0 for '%s'\n", nelems, name);
                    std::abort();
                }
            }

            // Re-entrant / repeated read of the same variable: drive
            // the parsed state through the region again to surface
            // use-after / double-handling issues.
            Mat_Rewind(matfd);
            matvar_t *again = Mat_VarRead(matfd, name);
            if (again != nullptr) {
                Mat_VarGetSize(again);
                Mat_VarFree(again);
            }

            if (info != nullptr)
                Mat_VarFree(info);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    // Also walk the generic iterator path once to keep broad coverage,
    // but reading data lazily per-variable via Mat_VarReadDataAll on a
    // fresh info struct (sequential path).
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    size_t seq = 0;
    while (seq < 64 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
        seq++;
    }

    Mat_Close(matfd);
    return 0;
}