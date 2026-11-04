#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Defensive variant-analysis harness for the HDF5/matio v7.3 read path.
//
// Root cause (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the matvar dimensions / class size (SafeMulDims + SafeMul), allocates a
// buffer of that size, and then hands the buffer to H5Dread. The HDF5 dataset's
// own on-disk layout (H5O_layout_copy-sized compact/contiguous storage) may
// describe a *larger* element span than matio's recomputed nbytes, so
// H5D__compact_readvv/H5VM_memcpyvv memcpy past the end of matvar->data. The
// assumption that is violated is: "matio's recomputed nbytes == the number of
// bytes HDF5 will actually transfer for this dataset".
//
// The reference harness drives Mat_VarReadNextInfo + Mat_VarReadDataAll
// generically. This harness instead:
//   - first exercises OTHER public entry points on the same parsed file state
//     (Mat_VarRead by name, Mat_VarReadInfo, struct/cell field traversal,
//     Mat_VarGetStructs-style queries, a second independent open) so coverage
//     of the sibling routing functions (ReadData, Mat_H5ReadNextReferenceData,
//     the field recursion in Mat_VarRead73) is reached BEFORE the anchored
//     crash site; and
//   - then anchors into the known read path.
//
// Byte mapping is kept identical to the reference harness: the whole (data,size)
// buffer becomes the temporary .mat file. This keeps the recorded PoC valid as
// a seed.

// Oracle: after a successful data read, the number of bytes matio claims
// (matvar->nbytes) must be consistent with rank/dims/data_size. A read that
// returns data but whose nbytes disagrees with the product of dims*data_size
// indicates the size matio used to size its buffer diverged from the geometry
// it reports — the same divergence that the HDF5 layout mismatch exploits.
static void check_size_consistency(matvar_t *matvar) {
    if (matvar == nullptr) return;
    if (matvar->data == nullptr) return;
    if (matvar->rank <= 0 || matvar->dims == nullptr) return;
    if (matvar->data_size <= 0) return;

    // Only check scalar numeric / char classes where nbytes == nelems*data_size
    // is a hard invariant of any correct implementation.
    switch (matvar->class_type) {
        case MAT_C_DOUBLE:
        case MAT_C_SINGLE:
        case MAT_C_INT64:
        case MAT_C_UINT64:
        case MAT_C_INT32:
        case MAT_C_UINT32:
        case MAT_C_INT16:
        case MAT_C_UINT16:
        case MAT_C_INT8:
        case MAT_C_UINT8:
        case MAT_C_CHAR:
            break;
        default:
            return;
    }
    if (matvar->isComplex) return; // complex storage split, skip

    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = (size_t)matvar->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow) return;

    size_t expect = nelems;
    if (matvar->data_size != 0 &&
        expect > (size_t)-1 / (size_t)matvar->data_size) {
        return; // would overflow; library's own SafeMul should have caught it
    }
    expect *= (size_t)matvar->data_size;

    if (matvar->nbytes != expect) {
        fprintf(stderr,
                "[oracle:nbytes_vs_dims] matvar->nbytes=%zu but "
                "prod(dims)*data_size=%zu (rank=%d class=%d)\n",
                (size_t)matvar->nbytes, expect, matvar->rank,
                (int)matvar->class_type);
        std::abort();
    }
}

// Recurse into struct/cell fields so the field-read recursion in
// Mat_VarRead73 (and Mat_H5ReadNextReferenceData for reference datasets) is
// exercised too.
static void walk_fields(mat_t *mat, matvar_t *matvar, int depth) {
    if (matvar == nullptr || depth > 6) return;

    check_size_consistency(matvar);

    if (matvar->class_type == MAT_C_STRUCT) {
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        char *const *names = Mat_VarGetStructFieldnames(matvar);
        (void)names;
        size_t nelems = 1;
        for (int i = 0; i < matvar->rank && matvar->dims; i++)
            nelems *= (size_t)matvar->dims[i];
        if (nelems > 4096) nelems = 4096;
        for (size_t e = 0; e < nelems; e++) {
            for (unsigned f = 0; f < nfields; f++) {
                matvar_t *field =
                    Mat_VarGetStructFieldByIndex(matvar, f, e);
                if (field != nullptr)
                    walk_fields(mat, field, depth + 1);
            }
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        matvar_t **cells = Mat_VarGetCells(matvar);
        (void)cells;
        size_t nelems = 1;
        for (int i = 0; i < matvar->rank && matvar->dims; i++)
            nelems *= (size_t)matvar->dims[i];
        if (nelems > 4096) nelems = 4096;
        for (size_t e = 0; e < nelems; e++) {
            matvar_t *cell = Mat_VarGetCell(matvar, (int)e);
            if (cell != nullptr)
                walk_fields(mat, cell, depth + 1);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->file mapping intact so the PoC seed
    // stays valid.
    FuzzerTemporaryFile temp_file(data, size);

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Pass 1: open the file, enumerate the directory by NAME, and read each
    // variable via the by-name entry point Mat_VarRead (routes through
    // ReadData -> Mat_VarRead73). This reaches sibling routing functions that
    // the generic Mat_VarReadNextInfo/Mat_VarReadDataAll loop may skip.
    {
        mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (mat != nullptr) {
            size_t ndir = 0;
            char **dir = Mat_GetDir(mat, &ndir);
            if (dir != nullptr) {
                for (size_t i = 0; i < ndir && i < 256; i++) {
                    if (dir[i] == nullptr) continue;
                    // Info-only read first (no data buffer allocated yet).
                    matvar_t *info = Mat_VarReadInfo(mat, dir[i]);
                    if (info != nullptr) {
                        Mat_VarGetSize(info);
                        Mat_VarFree(info);
                    }
                    // Full read by name: drives Mat_VarRead73 data path.
                    matvar_t *v = Mat_VarRead(mat, dir[i]);
                    if (v != nullptr) {
                        walk_fields(mat, v, 0);
                        Mat_VarGetSize(v);
                        Mat_VarFree(v);
                    }
                }
            }
            Mat_Close(mat);
        }
    }

    // ---- ANCHOR: the known crash path ---------------------------------
    // Pass 2: the classic streaming read loop that the recorded PoC was shaped
    // for. This is where the heap-buffer-overflow in H5VM_memcpyvv is reached.
    {
        mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (mat == nullptr) return 0;

        size_t n = 0;
        Mat_GetDir(mat, &n);
        Mat_Rewind(mat);

        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
            Mat_VarReadDataAll(mat, matvar);   // <- anchored crash site
            walk_fields(mat, matvar, 0);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }

        Mat_Close(mat);
    }

    return 0;
}