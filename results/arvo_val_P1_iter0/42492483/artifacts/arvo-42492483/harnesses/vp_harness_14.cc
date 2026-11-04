// Sibling-bug harness for the HDF5/matio Mat_VarRead73 heap-buffer-overflow.
//
// Root cause: Mat_VarRead73 sizes matvar->data from the *declared* dimensions
// (SafeMulDims -> nbytes) and then hands that buffer to H5Dread/H5D__read,
// which copies according to the dataset's *actual* on-disk layout size. When
// the declared element count / nbytes disagrees with what HDF5 believes the
// dataset holds, the copy overruns. The original harness found this via the
// generic Mat_VarReadDataAll() path.
//
// This harness drives the SAME parsed state (same bytes-to-file mapping as the
// reference harness) into the region through a DIFFERENT call sequence and adds
// a metamorphic / consistency oracle that no sanitizer performs:
//   - After reading variable INFO (dims/class/nbytes computed by matio), we
//     independently recompute the expected byte count from the public fields
//     (dims * rank, class size) and compare against matvar->nbytes BEFORE any
//     data read occurs. A disagreement that matio did not itself flag is a
//     latent integer/size inconsistency -> [oracle:size_mismatch].
//   - We then exercise Mat_VarReadDataLinear (a sibling entry into ReadData ->
//     Mat_VarRead73 with a different access pattern) to vary the stack to the
//     fault.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

static size_t ClassElemSize(enum matio_classes ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return sizeof(double);
        case MAT_C_SINGLE: return sizeof(float);
        case MAT_C_INT64:  return 8;
        case MAT_C_UINT64: return 8;
        case MAT_C_INT32:  return 4;
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:  return 2;
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:   return 1;
        case MAT_C_UINT8:  return 1;
        default:           return 0; /* unknown / not a simple numeric class */
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: write the raw input
    // to a temp file and open it as a MAT file. This keeps the recorded PoC a
    // valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Use a mode byte carved from the tail of the input to vary the call path
    // the fuzzer mutations can explore, without disturbing the header-bearing
    // front of the PoC.
    unsigned mode = (size > 0) ? (data[size - 1] & 0x3u) : 0u;

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // ---- Consistency oracle (runs on INFO, before data copy) ----
        // matio has already computed matvar->nbytes from the declared dims and
        // class. Independently recompute from the public rank/dims fields and
        // compare. Any correct implementation keeps these in agreement for a
        // simple numeric class with a known element size. If matio accepted the
        // variable (did not NULL it out) but the sizes disagree, that is the
        // same declared-vs-actual size divergence that underlies the overflow,
        // caught here where no sanitizer looks.
        size_t elem = ClassElemSize(matvar->class_type);
        if (elem != 0 && matvar->rank > 0 && matvar->dims != nullptr &&
            !matvar->isComplex) {
            // Multiply dims with overflow guard.
            size_t nelems = 1;
            bool overflow = false;
            for (int i = 0; i < matvar->rank; i++) {
                size_t d = matvar->dims[i];
                if (d != 0 && nelems > (SIZE_MAX / d)) {
                    overflow = true;
                    break;
                }
                nelems *= d;
            }
            if (!overflow) {
                size_t expected_nbytes = 0;
                if (nelems != 0 && elem != 0 &&
                    nelems > (SIZE_MAX / elem)) {
                    overflow = true;
                } else {
                    expected_nbytes = nelems * elem;
                }
                if (!overflow && matvar->nbytes != 0 &&
                    matvar->nbytes != expected_nbytes) {
                    fprintf(stderr,
                            "[oracle:size_mismatch] class=%d rank=%d "
                            "matvar->nbytes=%zu recomputed=%zu (nelems=%zu "
                            "elem=%zu)\n",
                            (int)matvar->class_type, matvar->rank,
                            matvar->nbytes, expected_nbytes, nelems, elem);
                    std::abort();
                }
            }
        }

        // ---- Drive the region through different entry points / orders ----
        switch (mode) {
            case 0: {
                // Generic full read (the reference path). Included so mutations
                // can still reach it, but it is not the only path exercised.
                Mat_VarReadDataAll(matfd, matvar);
                break;
            }
            case 1: {
                // Linear read: a sibling entry (ReadDataSlab-style) into the
                // same ReadData -> Mat_VarRead73 machinery with a different
                // access pattern -> different stack to the fault.
                if (matvar->rank > 0 && matvar->dims != nullptr) {
                    int start = 0;
                    int stride = 1;
                    size_t edge = matvar->dims[0];
                    if (edge == 0) edge = 1;
                    Mat_VarReadDataLinear(matfd, matvar, start, stride,
                                          (int)edge);
                } else {
                    Mat_VarReadDataAll(matfd, matvar);
                }
                break;
            }
            case 2: {
                // Full read followed by GetSize/write-size queries, exercising
                // the post-read accessors against a buffer sized by the same
                // (possibly inconsistent) nbytes.
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarGetSize(matvar);
                break;
            }
            default: {
                // Re-entrant: read all, then attempt a linear read on the same
                // already-populated variable to probe double-path behaviour.
                Mat_VarReadDataAll(matfd, matvar);
                if (matvar->rank > 0 && matvar->dims != nullptr) {
                    size_t edge = matvar->dims[0];
                    if (edge == 0) edge = 1;
                    Mat_VarReadDataLinear(matfd, matvar, 0, 1, (int)edge);
                }
                break;
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}