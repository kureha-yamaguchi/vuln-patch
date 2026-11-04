#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the H5Dread/memcpy heap-buffer-overflow reached via
// Mat_VarRead73.  Instead of driving the generic Mat_VarReadDataAll() path that
// the original crash used, we route the SAME parsed HDF5 (MAT 7.3) state through
// DIFFERENT public read entry points: Mat_VarReadDataLinear() and the
// slab-oriented Mat_VarReadData().  These reach ReadData()->Mat_VarRead73()
// (and sibling H5 read helpers) through a different call sequence, so the stack
// to the fault, if any, differs from the already-found one.
//
// We also add a metamorphic oracle: a variable's declared element count
// (product of dims) must agree with nbytes/data_size once read.  A correct
// implementation keeps these consistent; a fix that merely clamps the memcpy
// length without fixing the dims/nbytes relation would be caught here even if
// no sanitizer fires.

static size_t declared_nelems(const matvar_t *mv) {
    size_t n = 1;
    if (mv->rank <= 0 || mv->dims == nullptr) return 0;
    for (int i = 0; i < mv->rank; i++) {
        size_t d = (size_t)mv->dims[i];
        if (d == 0) return 0;
        // saturating multiply to avoid UB in the oracle itself
        if (d != 0 && n > (size_t)-1 / d) return (size_t)-1;
        n *= d;
    }
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->file mapping so the recorded PoC
    // remains a valid seed: the whole input is the MAT file.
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

        // Choose a read mode based on the current file position parity of the
        // variable's rank, so mutations exercise all branches over time.
        int mode = (matvar->rank >= 0) ? (matvar->rank & 3) : 0;

        switch (mode) {
            case 0: {
                // Partial-slab read: Mat_VarReadDataLinear with a bounded edge.
                // This drives Mat_VarRead73 / H5 read helpers through a
                // different top-level entry than Mat_VarReadDataAll.
                if (matvar->rank > 0 && matvar->dims != nullptr) {
                    size_t total = declared_nelems(matvar);
                    if (total == 0) total = 1;
                    int edge = (int)(total > 8 ? 8 : total);
                    if (edge < 1) edge = 1;
                    size_t data_sz = (matvar->data_size > 0) ? matvar->data_size
                                                             : sizeof(double);
                    std::vector<unsigned char> buf((size_t)edge * data_sz + 16, 0);
                    Mat_VarReadDataLinear(matfd, matvar, buf.data(),
                                          0, 1, edge);
                }
                break;
            }
            case 1: {
                // Slab read with start/stride/edge arrays per rank.
                if (matvar->rank > 0 && matvar->dims != nullptr) {
                    int rank = matvar->rank;
                    std::vector<int> start(rank, 0);
                    std::vector<int> stride(rank, 1);
                    std::vector<int> edge(rank, 1);
                    size_t total = 1;
                    for (int i = 0; i < rank; i++) {
                        int d = (int)matvar->dims[i];
                        edge[i] = (d > 2) ? 2 : (d > 0 ? d : 1);
                        total *= (size_t)edge[i];
                    }
                    size_t data_sz = (matvar->data_size > 0) ? matvar->data_size
                                                             : sizeof(double);
                    std::vector<unsigned char> buf(total * data_sz + 16, 0);
                    Mat_VarReadData(matfd, matvar, buf.data(),
                                    start.data(), stride.data(), edge.data());
                }
                break;
            }
            default: {
                // Full read: the generic path, but followed by the oracle.
                Mat_VarReadDataAll(matfd, matvar);
                break;
            }
        }

        // Metamorphic / consistency oracle on whatever got populated.
        if (matvar->data != nullptr && matvar->nbytes > 0 &&
            matvar->data_size > 0) {
            size_t ndecl = declared_nelems(matvar);
            if (ndecl != 0 && ndecl != (size_t)-1) {
                size_t nbytes_elems = matvar->nbytes / matvar->data_size;
                // For a correct read, the number of stored elements derived
                // from nbytes must not exceed the declared element count
                // (complex data doubles the bytes, so allow 2x slack).
                if (nbytes_elems > ndecl * 2 + 1) {
                    fprintf(stderr,
                            "[oracle:nbytes_dims_mismatch] nbytes_elems=%zu "
                            "declared=%zu rank=%d\n",
                            nbytes_elems, ndecl, matvar->rank);
                    std::abort();
                }
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}