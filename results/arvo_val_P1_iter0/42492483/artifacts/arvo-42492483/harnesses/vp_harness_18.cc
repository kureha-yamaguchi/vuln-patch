#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/MAT 7.3 read path crash reached via
// Mat_VarRead73 -> H5Dread -> ... -> memcpy (heap-buffer-overflow).
//
// The reference harness drives Mat_VarReadDataAll (the whole-variable read).
// We instead route the SAME parsed state through the *partial* read entry
// points -- Mat_VarReadData (hyperslab) and Mat_VarReadDataLinear (linear
// subset) -- which allocate their own destination buffers sized from the
// caller-supplied start/stride/edge/count arguments rather than from the
// variable's own nbytes.  These enter the same HDF5 compact/contig read
// machinery along a different stack, which is the under-fuzzed region.
//
// We also add a metamorphic/consistency oracle: the size reported by
// Mat_VarGetSize must be consistent with the declared dimensions times the
// element size for the numeric/char classes.  A mismatch indicates the same
// integer-size-computation root cause (the dimension product that sizes the
// allocation disagreeing with what the read path copies) without needing a
// sanitizer to fire.

static size_t class_elem_size(enum matio_classes ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return 8;
        case MAT_C_SINGLE: return 4;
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC bytes-to-API mapping: write raw (data,size) to a temp file
    // and open it with the real matio API.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        int rank = matvar->rank;

        // Only attempt partial reads for ranks we can describe, to keep the
        // start/stride/edge arrays well-formed.
        if (rank > 0 && rank <= 8 && matvar->dims != nullptr) {
            // Hyperslab read: one element at the origin along each dim.
            std::vector<int> start(rank);
            std::vector<int> stride(rank);
            std::vector<int> edge(rank);
            size_t nread = 1;
            bool ok_dims = true;
            for (int i = 0; i < rank; i++) {
                start[i]  = 0;
                stride[i] = 1;
                size_t d = matvar->dims[i];
                if (d == 0) { ok_dims = false; break; }
                // Read at most 2 elements along each dim to keep buffer small
                // but still exercise the gather/memcpy path.
                int e = (d >= 2) ? 2 : 1;
                edge[i] = e;
                nread *= (size_t)e;
            }

            size_t esz = class_elem_size(matvar->class_type);
            if (matvar->class_type == MAT_C_CHAR)
                esz = Mat_SizeOf(matvar->data_type);

            if (ok_dims && esz != 0 && nread != 0) {
                size_t bytes = nread * esz;
                if (matvar->isComplex) {
                    mat_complex_split_t cs;
                    cs.Re = malloc(bytes);
                    cs.Im = malloc(bytes);
                    if (cs.Re && cs.Im) {
                        Mat_VarReadData(matfd, matvar, &cs,
                                        start.data(), stride.data(), edge.data());
                    }
                    free(cs.Re);
                    free(cs.Im);
                } else {
                    void *buf = malloc(bytes);
                    if (buf) {
                        Mat_VarReadData(matfd, matvar, buf,
                                        start.data(), stride.data(), edge.data());
                    }
                    free(buf);
                }
            }

            // Linear read: a small contiguous span from the origin.
            if (esz != 0) {
                int lstart = 0;
                int lstride = 1;
                int ledge = 1;
                size_t bytes = (size_t)ledge * esz;
                if (matvar->isComplex) {
                    mat_complex_split_t cs;
                    cs.Re = malloc(bytes);
                    cs.Im = malloc(bytes);
                    if (cs.Re && cs.Im) {
                        Mat_VarReadDataLinear(matfd, matvar, &cs,
                                              lstart, lstride, ledge);
                    }
                    free(cs.Re);
                    free(cs.Im);
                } else {
                    void *buf = malloc(bytes);
                    if (buf) {
                        Mat_VarReadDataLinear(matfd, matvar, buf,
                                              lstart, lstride, ledge);
                    }
                    free(buf);
                }
            }
        }

        // Also do the whole-variable read so the HDF5 read path is populated
        // and nbytes becomes meaningful for the oracle below.
        Mat_VarReadDataAll(matfd, matvar);

        // ---- Oracle: declared size vs element-size*dim-product -------------
        // For fixed-width numeric/char classes, a correct implementation must
        // have nbytes == (product of dims) * element_size whenever it actually
        // allocated/read data.  A disagreement is the integer-size root cause
        // manifesting as wrong-output without a crash.
        {
            size_t esz = class_elem_size(matvar->class_type);
            if (matvar->class_type == MAT_C_CHAR)
                esz = Mat_SizeOf(matvar->data_type);

            if (esz != 0 && matvar->data != nullptr && matvar->rank > 0 &&
                matvar->dims != nullptr && !matvar->isComplex) {
                // Compute product of dims with overflow guard.
                bool overflow = false;
                size_t nelems = 1;
                for (int i = 0; i < matvar->rank; i++) {
                    size_t d = matvar->dims[i];
                    if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
                    nelems *= d;
                }
                if (!overflow) {
                    bool ebytes_overflow =
                        (esz != 0 && nelems > (size_t)-1 / esz);
                    if (!ebytes_overflow) {
                        size_t expected = nelems * esz;
                        if (matvar->nbytes != 0 && matvar->nbytes != expected) {
                            fprintf(stderr,
                                "[oracle:nbytes_dims_mismatch] nbytes=%zu "
                                "expected=%zu (nelems=%zu esz=%zu class=%d)\n",
                                (size_t)matvar->nbytes, expected, nelems, esz,
                                (int)matvar->class_type);
                            std::abort();
                        }
                    }
                }
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}