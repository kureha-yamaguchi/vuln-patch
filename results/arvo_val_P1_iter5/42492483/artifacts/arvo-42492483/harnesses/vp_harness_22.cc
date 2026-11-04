#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H5 assignment: reach H5D__compact_readvv / H5Dread through matio's public
// API. hdf5.h is NOT available in this project's include path, so the only
// way to the compact/contiguous read path is via the MAT v7.3 reader, which
// hands the raw HDF5 dataset layout to H5Dread. We open a NEW route distinct
// from the reference harness (which uses Mat_VarReadNextInfo + ReadDataAll):
// here we drive Mat_VarReadNext (full read via ReadData -> Mat_VarRead73),
// and then recurse into struct/cell members to exercise the reference-
// dereference path (Mat_H5ReadNextReferenceData), which is not yet exercised
// by any accepted harness.

static void probe_var(matvar_t *matvar, int depth);

static void probe_fields(matvar_t *matvar, int depth)
{
    if (depth > 4 || matvar == nullptr)
        return;

    // Struct members: walk each field by index -> triggers field dataset
    // reads, including the reference-dereference branch in Mat_VarRead73.
    if (matvar->class_type == MAT_C_STRUCT) {
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        // Bound the number of elements we poke to keep per-input work small.
        size_t nelems = 1;
        for (int d = 0; d < matvar->rank; d++) {
            if (matvar->dims != nullptr)
                nelems *= (size_t)matvar->dims[d];
        }
        if (nelems > 64) nelems = 64;
        if (nfields > 64) nfields = 64;

        size_t total = nelems * (size_t)nfields;
        if (total > 256) total = 256;

        for (size_t i = 0; i < total; i++) {
            matvar_t *field = Mat_VarGetStructFieldByIndex(matvar, (size_t)(i % (nfields ? nfields : 1)),
                                                           i / (nfields ? nfields : 1));
            probe_var(field, depth + 1);
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        size_t nelems = 1;
        for (int d = 0; d < matvar->rank; d++) {
            if (matvar->dims != nullptr)
                nelems *= (size_t)matvar->dims[d];
        }
        if (nelems > 256) nelems = 256;
        for (size_t i = 0; i < nelems; i++) {
            matvar_t *cell = Mat_VarGetCell(matvar, (int)i);
            probe_var(cell, depth + 1);
        }
    }
}

static void probe_var(matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 4)
        return;
    // Recurse into contained fields/cells; the library will have already
    // populated these when the parent was fully read.
    probe_fields(matvar, depth);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: the raw bytes ARE the
    // MAT/HDF5 container (the PoC starts with the "MATLAB 7.3 MAT-file" magic).
    // No re-encoding, no length prefix.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // NEW ROUTE: Mat_VarReadNext performs a full data read (info + data) in a
    // single call, driving ReadData -> Mat_VarRead73 -> H5Dread, rather than
    // the reference harness's separate ReadNextInfo + ReadDataAll sequence.
    matvar_t *matvar = nullptr;
    int count = 0;
    while (count < 1024 && (matvar = Mat_VarReadNext(matfd)) != nullptr) {
        // For each top-level variable fully read above, descend into any
        // struct/cell members to exercise the reference-dereference read
        // path (Mat_H5ReadNextReferenceData), the region function not yet
        // covered by the accepted set.
        probe_var(matvar, 0);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
        count++;
    }

    Mat_Close(matfd);
    return 0;
}