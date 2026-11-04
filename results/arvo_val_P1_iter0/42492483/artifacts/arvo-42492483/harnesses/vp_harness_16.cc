#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio compact-read heap-buffer-overflow.
//
// Root cause: Mat_VarRead73 computes matvar->nbytes from the declared class
// size times the product of declared dims, then allocates that many bytes and
// asks HDF5 to read into it. If the on-disk HDF5 dataset layout disagrees with
// matvar's declared dims/type, the HDF5 read path (H5VM_memcpyvv) copies a
// length derived from the file, not from the matio allocation -> OOB.
//
// The original set already walked the Mat_VarReadDataAll / default read path.
// Here we diverge: we drive the SAME parsed state through DIFFERENT public
// entry points and call orders --
//   * Mat_VarReadDataLinear (linear/hyperslab read path),
//   * Mat_VarRead by name (fresh re-read from info),
//   * repeated/re-entrant reads of the same variable,
// so the stack into the faulting region differs. We also add a metamorphic
// oracle: Mat_VarGetSize must agree with nbytes/data_size consistency and must
// be stable across repeated reads of the same logical variable.

static size_t dims_product(const matvar_t *mv) {
    if (mv == nullptr || mv->dims == nullptr || mv->rank <= 0)
        return 0;
    size_t p = 1;
    for (int i = 0; i < mv->rank; i++) {
        size_t d = (size_t)mv->dims[i];
        if (d == 0) return 0;
        // saturating guard to avoid our own overflow in the oracle
        if (p > (size_t)-1 / (d ? d : 1)) return (size_t)-1;
        p *= d;
    }
    return p;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // Keep the reference harness's bytes->API mapping exactly: write the raw
    // fuzz bytes to a temp file and open it as a MAT file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // A couple of bytes decide which sibling path we take, derived from input
    // so mutations explore the alternatives.
    const uint8_t mode = data[0];
    const uint8_t depth = data[1];

    // Pass 1: walk variables via info, drive them through the LINEAR read path
    // (different entry into the HDF5 read region than ReadDataAll).
    {
        matvar_t *matvar = nullptr;
        unsigned count = 0;
        while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && count < 64) {
            count++;

            // Metamorphic / consistency oracle on the INFO (pre-read) state:
            // nbytes, if already populated, should be a multiple of data_size
            // when data_size is non-zero. A mismatch signals the exact kind of
            // inconsistency (declared type size vs. byte count) that underlies
            // the overflow.
            if (matvar->data_size > 0 && matvar->nbytes > 0) {
                if ((matvar->nbytes % (size_t)matvar->data_size) != 0) {
                    fprintf(stderr,
                        "[oracle:nbytes_not_multiple_of_data_size] "
                        "nbytes=%zu data_size=%d\n",
                        matvar->nbytes, matvar->data_size);
                    std::abort();
                }
            }

            // Numeric classes support a linear read; others we read fully.
            bool numeric =
                matvar->class_type == MAT_C_DOUBLE ||
                matvar->class_type == MAT_C_SINGLE ||
                matvar->class_type == MAT_C_INT64 ||
                matvar->class_type == MAT_C_UINT64 ||
                matvar->class_type == MAT_C_INT32 ||
                matvar->class_type == MAT_C_UINT32 ||
                matvar->class_type == MAT_C_INT16 ||
                matvar->class_type == MAT_C_UINT16 ||
                matvar->class_type == MAT_C_INT8 ||
                matvar->class_type == MAT_C_UINT8;

            if (numeric && (mode & 1)) {
                size_t total = dims_product(matvar);
                if (total > 0 && total != (size_t)-1) {
                    int start = 0;
                    int stride = 1;
                    // Read a prefix window; if total is tiny just read all.
                    int edge = (int)(total > 8 ? 8 : total);
                    if (edge > 0) {
                        // Mat_VarReadDataLinear(mat, matvar, start, stride, edge)
                        Mat_VarReadDataLinear(matfd, matvar, start, stride, edge);
                    }
                } else {
                    Mat_VarReadDataAll(matfd, matvar);
                }
            } else {
                Mat_VarReadDataAll(matfd, matvar);
            }

            // Post-read oracle: if data was materialised, the library's own
            // size accounting must agree with its byte count. Any correct
            // implementation keeps GetSize consistent with nbytes/data_size.
            if (matvar->data != nullptr && matvar->data_size > 0) {
                size_t gs = Mat_VarGetSize(matvar);
                size_t expect = dims_product(matvar);
                if (expect != 0 && expect != (size_t)-1) {
                    size_t expect_elems = expect;
                    // GetSize returns total byte footprint incl. metadata; we
                    // only assert the element count encoded in nbytes/data_size
                    // is self-consistent, not the exact GetSize value.
                    if (matvar->nbytes > 0 &&
                        (matvar->nbytes / (size_t)matvar->data_size) !=
                            expect_elems) {
                        fprintf(stderr,
                            "[oracle:nelems_mismatch] "
                            "nbytes/data_size=%zu dims_product=%zu getsize=%zu\n",
                            matvar->nbytes / (size_t)matvar->data_size,
                            expect_elems, gs);
                        std::abort();
                    }
                }
            }

            Mat_VarFree(matvar);
        }
    }

    // Pass 2: sibling entry point — re-read variables BY NAME via Mat_VarRead,
    // which re-parses info and reads data in one call (a different call order
    // into the same region than ReadNextInfo + ReadDataAll). Driven for a few
    // directory entries selected by the input.
    {
        Mat_Rewind(matfd);
        size_t n = 0;
        char **dir = Mat_GetDir(matfd, &n);
        if (dir != nullptr && n > 0) {
            unsigned iters = (unsigned)(depth % 8) + 1;
            for (unsigned k = 0; k < iters; k++) {
                size_t idx = (size_t)((data[(2 + k) % size]) % n);
                const char *name = dir[idx];
                if (name == nullptr)
                    continue;

                matvar_t *a = Mat_VarRead(matfd, name);
                if (a == nullptr)
                    continue;

                size_t sz_a = Mat_VarGetSize(a);

                // Re-entrant read of the SAME name: idempotence oracle. Two
                // independent reads of the same stored variable must report the
                // same size. A divergence means the read path is using stale or
                // input-dependent length state -- the sibling of the overflow.
                matvar_t *b = Mat_VarRead(matfd, name);
                if (b != nullptr) {
                    size_t sz_b = Mat_VarGetSize(b);
                    if (sz_a != sz_b) {
                        fprintf(stderr,
                            "[oracle:read_not_idempotent] name=%s size1=%zu "
                            "size2=%zu\n",
                            name, sz_a, sz_b);
                        std::abort();
                    }
                    Mat_VarFree(b);
                }

                Mat_VarFree(a);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}