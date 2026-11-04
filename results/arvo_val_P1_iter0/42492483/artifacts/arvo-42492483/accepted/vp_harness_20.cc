#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Compute the expected element size for a matio class/type, or 0 if unknown.
static size_t ExpectedElemSize(const matvar_t *mv) {
    switch (mv->class_type) {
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
        default: return 0;
    }
}

// Multiply all dimensions, detecting overflow. Returns false on overflow.
static bool SafeDimProduct(const matvar_t *mv, size_t *out) {
    size_t n = 1;
    for (int i = 0; i < mv->rank; i++) {
        size_t d = (size_t)mv->dims[i];
        if (d != 0 && n > (size_t)-1 / d) return false;
        n *= d;
    }
    *out = n;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Anchor: same bytes-to-file mapping as the reference harness.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Use a couple of leading bytes to vary which partial-read path we drive,
    // so the fuzzer's mutations explore different entry points into the region.
    unsigned char mode = (size > 0) ? data[0] : 0;

    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        // ---- Metamorphic / consistency oracle ----------------------------
        // For the numeric classes, matio computes nbytes = nelems * elem_size.
        // Any correct implementation must keep nbytes consistent with the
        // product of dims and the element size (modulo overflow, which we
        // guard for). A mismatch means the info-parse already produced an
        // inconsistent descriptor -- the very precondition that lets the
        // downstream read memcpy past the allocated buffer.
        size_t es = ExpectedElemSize(matvar);
        if (es != 0 && matvar->rank > 0 && matvar->dims != nullptr) {
            size_t nelems = 0;
            if (SafeDimProduct(matvar, &nelems)) {
                // only check when the full product itself does not overflow
                if (nelems != 0 && nelems <= ((size_t)-1) / es) {
                    size_t expect = nelems * es;
                    // matvar->nbytes is populated during data read; before read
                    // it may be 0, so only assert when it is set non-zero.
                    if (matvar->nbytes != 0 && matvar->nbytes != expect) {
                        fprintf(stderr,
                            "[oracle:nbytes_mismatch] class=%d nbytes=%zu "
                            "expect=%zu (nelems=%zu elem=%zu)\n",
                            (int)matvar->class_type,
                            (size_t)matvar->nbytes, expect, nelems, es);
                        std::abort();
                    }
                }
            }
        }
        // ------------------------------------------------------------------

        // Drive the SAME parsed state through partial-read entry points that
        // the reference harness never calls (it only uses Mat_VarReadDataAll).
        // These reach Mat_VarRead73 -> H5Dread via a different call path.
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            int rank = matvar->rank;

            // Build start/stride/edge arrays sized to the variable's rank.
            std::vector<int> start(rank, 0);
            std::vector<int> stride(rank, 1);
            std::vector<int> edge(rank, 1);
            for (int i = 0; i < rank; i++) {
                int d = (int)matvar->dims[i];
                edge[i] = (d > 0) ? d : 1;
            }

            switch (mode & 0x3) {
                case 0:
                    // Hyperslab read of the whole variable.
                    Mat_VarReadData(matfd, matvar,
                                    /*data*/ nullptr,
                                    start.data(), stride.data(), edge.data());
                    break;
                case 1: {
                    // Linear read over the product of dims.
                    size_t total = 1;
                    for (int i = 0; i < rank; i++) total *= edge[i];
                    int lin = (total > 0x7fffffff) ? 1 : (int)total;
                    Mat_VarReadDataLinear(matfd, matvar, /*data*/ nullptr,
                                          0, 1, lin);
                    break;
                }
                case 2:
                    // Degenerate linear read.
                    Mat_VarReadDataLinear(matfd, matvar, /*data*/ nullptr,
                                          0, 1, 1);
                    break;
                default:
                    // Fall back to the all-data path for struct/cell contents.
                    Mat_VarReadDataAll(matfd, matvar);
                    break;
            }
        } else {
            Mat_VarReadDataAll(matfd, matvar);
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}