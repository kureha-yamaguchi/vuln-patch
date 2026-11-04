#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Recursively walk struct/cell members so that the HDF5 reference-dereference
// path (Mat_H5ReadNextReferenceData) and the per-field Mat_VarRead73 calls are
// exercised -- a route the generic reference harness never takes.
static void explore_var(mat_t *mat, matvar_t *matvar, int depth) {
    if (matvar == nullptr || depth > 6)
        return;

    // Metamorphic / consistency oracle: after reading data, the declared
    // element count (product of dims) times element size must agree with the
    // reported byte count. A fix that validates the layout-vs-dims mismatch
    // keeps this invariant; the vulnerable reader violates it.
    if (matvar->rank > 0 && matvar->dims != nullptr) {
        size_t nelems = 1;
        int overflow = 0;
        for (int r = 0; r < matvar->rank; r++) {
            size_t d = matvar->dims[r];
            if (d != 0 && nelems > (size_t)-1 / d) { overflow = 1; break; }
            nelems *= d;
        }
        if (!overflow && matvar->data != nullptr && matvar->nbytes > 0) {
            size_t esz = Mat_SizeOf(matvar->data_type);
            if (esz != 0 && nelems != 0) {
                // nbytes should be <= nelems*esz*(complex?2:1) for a sane var.
                size_t mult = matvar->isComplex ? 2 : 1;
                if (nelems <= ((size_t)-1) / esz) {
                    size_t expect = nelems * esz * mult;
                    if (matvar->nbytes > expect &&
                        matvar->class_type != MAT_C_STRUCT &&
                        matvar->class_type != MAT_C_CELL) {
                        fprintf(stderr,
                            "[oracle:nbytes-vs-dims] nbytes=%zu expect<=%zu "
                            "nelems=%zu esz=%zu class=%d\n",
                            (size_t)matvar->nbytes, expect, nelems, esz,
                            (int)matvar->class_type);
                        std::abort();
                    }
                }
            }
        }
    }

    switch (matvar->class_type) {
        case MAT_C_STRUCT: {
            int nfields = Mat_VarGetNumberOfFields(matvar);
            // Walk struct fields -> for HDF5 datasets-of-references this drives
            // Mat_H5ReadNextReferenceData inside Mat_VarRead73.
            size_t nelems = 1;
            if (matvar->rank > 0 && matvar->dims) {
                for (int r = 0; r < matvar->rank; r++) nelems *= matvar->dims[r];
            }
            if (nfields > 0 && nelems > 0 && nelems < 4096) {
                for (size_t e = 0; e < nelems; e++) {
                    for (int f = 0; f < nfields; f++) {
                        matvar_t *fv =
                            Mat_VarGetStructFieldByIndex(matvar, (size_t)f, e);
                        explore_var(mat, fv, depth + 1);
                    }
                }
            }
            break;
        }
        case MAT_C_CELL: {
            matvar_t **cells = (matvar_t **)matvar->data;
            size_t nelems = 1;
            if (matvar->rank > 0 && matvar->dims) {
                for (int r = 0; r < matvar->rank; r++) nelems *= matvar->dims[r];
            }
            if (cells != nullptr && nelems > 0 && nelems < 4096) {
                for (size_t c = 0; c < nelems; c++) {
                    matvar_t *cv = Mat_VarGetCell(matvar, (int)c);
                    explore_var(mat, cv, depth + 1);
                }
            }
            break;
        }
        default:
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's exact byte->API mapping: the raw bytes
    // become a MAT file on disk, opened read-only. This makes the recorded
    // PoC a valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // New route: read variables via name-info then the LINEAR read entry point
    // (Mat_VarReadDataLinear) and the recursive struct/cell dereference walk,
    // instead of the generic Mat_VarReadDataAll loop. The linear read path and
    // Mat_H5ReadNextReferenceData are not exercised by the accepted set.
    matvar_t *matvar = nullptr;
    int guard = 0;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr && guard < 512) {
        guard++;

        // Drive the on-disk data read through the LINEAR entry point first.
        // This computes nbytes from dims/class and issues the HDF5 read along a
        // different public call path than Mat_VarReadDataAll.
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            // Correct matio signature:
            // int Mat_VarReadDataLinear(mat_t*, matvar_t*, void*, int start,
            //                           int stride, int edge);
            size_t nelems = 1;
            int ovf = 0;
            for (int r = 0; r < matvar->rank; r++) {
                size_t d = matvar->dims[r];
                if (d != 0 && nelems > (size_t)-1 / d) { ovf = 1; break; }
                nelems *= d;
            }
            if (!ovf && nelems > 0 && nelems < (1u << 24)) {
                size_t esz = Mat_SizeOf(matvar->data_type);
                if (esz == 0) esz = 1;
                size_t mult = matvar->isComplex ? 2 : 1;
                // Allocate a destination sized to the DECLARED extent only;
                // if the HDF5 layout over-reads, this buffer overflows -- the
                // same root-cause mismatch, reached via the linear read path.
                size_t cap = nelems;
                if (cap > (size_t)-1 / (esz * mult)) cap = 1024;
                void *buf = calloc(cap, esz * mult);
                if (buf != nullptr) {
                    int edge = (int)((nelems > 0x7fffffff) ? 1 : nelems);
                    if (edge < 1) edge = 1;
                    Mat_VarReadDataLinear(mat, matvar, buf, 0, 1, edge);
                    free(buf);
                }
            }
        }

        // Then populate the full variable and recurse into struct/cell members
        // to reach the reference-dereference branch of Mat_VarRead73.
        Mat_VarReadDataAll(mat, matvar);
        explore_var(mat, matvar, 0);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}