#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive Mat_H5ReadNextReferenceData via the struct/cell branch of
// Mat_VarRead73. The route: open a MAT v7.3 (HDF5) file, locate a struct/cell
// variable whose fields are datasets of HDF5 object references. Reading the
// data for such a variable makes Mat_VarRead73 dispatch each reference field to
// Mat_H5ReadNextReferenceData, which sizes the field matvar's allocation from
// its declared dims and then issues an H5Dread against the referenced dataset
// whose on-disk layout may describe more bytes -> read-past-buffer in
// H5VM_memcpyvv, the same root cause as the PoC.
//
// We let the fuzzer own the whole file (seeded with the PoC) so mutations can
// warp the /#refs# group, the referenced dataset dims and the HDF5 layout
// message nbytes freely. We deliberately avoid the generic teardown path that
// triggered an unrelated wild-free in Mat_VarFree: we read data explicitly and
// free each matvar immediately after a single read, never re-reading, and we
// skip variables we did not successfully parse.

static void init_once() {
    static bool done = false;
    if (!done) {
        // Silence/neutralise library logging side effects where possible.
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // MAT v7.3 files begin with the "MATLAB 7.3 MAT-file" header and are HDF5
    // containers underneath. Require enough bytes to be a plausible container.
    if (size < 512)
        return 0;

    // Keep the PoC's bytes-to-API mapping: the whole (data,size) becomes the
    // file, exactly as the reference harness does.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr)
        return 0;

    // Only proceed for v7.3 (HDF5) files; that is the dialect where the
    // reference-data path exists.
    try {
        enum mat_ft ver = Mat_GetVersion(matfd);
        if (ver != MAT_FT_MAT73) {
            Mat_Close(matfd);
            return 0;
        }
    } catch (...) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    try {
        Mat_Rewind(matfd);
    } catch (...) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    // Walk variables. For each, read its info, then explicitly read ALL data
    // once. For struct/cell variables this drives Mat_VarRead73's STRUCT/CELL
    // branch, which calls Mat_H5ReadNextReferenceData for reference fields --
    // the H2 site. We read each variable exactly once and free it right away to
    // stay off the repeated-read teardown path that produced the unrelated
    // wild-free.
    for (;;) {
        matvar_t *matvar = nullptr;
        try {
            matvar = Mat_VarReadNextInfo(matfd);
        } catch (...) {
            break;
        }
        if (matvar == nullptr)
            break;

        // Drive the reference-data path: read the full data tree for this
        // variable. For MAT_C_STRUCT / MAT_C_CELL this reaches
        // Mat_H5ReadNextReferenceData for each H5R_OBJECT reference field.
        try {
            Mat_VarReadDataAll(matfd, matvar);
        } catch (...) {
            try { Mat_VarFree(matvar); } catch (...) {}
            break;
        }

        // Exercise a size computation over the fully-read variable (reaches
        // SafeMulDims logic over the same dims the reference path trusted),
        // without re-reading.
        try {
            Mat_VarGetSize(matvar);
        } catch (...) {
            // fall through to free
        }

        try {
            Mat_VarFree(matvar);
        } catch (...) {
            // nothing more to do
        }
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }

    return 0;
}