#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the MAT v7.3 (HDF5) data-read path into Mat_VarRead73's
// STRUCT/CELL branch, which dispatches fields holding H5R_OBJECT references
// into Mat_H5ReadNextReferenceData -> H5Dread -> H5VM_memcpyvv.
//
// Byte-to-API mapping is kept identical to the reference harness for the PoC:
// (data, size) is written verbatim to a temp file and opened with Mat_Open.
// We then read each variable's data once (Mat_VarReadData), which is the path
// that reaches the dims-vs-HDF5-size read overflow. We deliberately avoid
// Mat_GetDir (HDF5 link-iteration strlen overflow, unrelated) and avoid the
// fragile repeated-read / half-initialised teardown that triggers the
// unrelated wild-free in Mat_VarFree.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least the MAT 7.3 / HDF5 signature region to be meaningful.
    if (size < 128)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr)
        return 0;

    // Only operate on MAT 7.3 (HDF5-backed) files: that is the dialect where
    // Mat_VarRead73 (and its reference dispatch Mat_H5ReadNextReferenceData)
    // runs. For other versions this harness has nothing to say.
    enum mat_ft ver;
    try {
        ver = Mat_GetVersion(matfd);
    } catch (...) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }
    if (ver != MAT_FT_MAT73) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    // Walk the variables via the info API (same enumeration the reference
    // harness uses), then force the full data read for each. Reading the data
    // is what descends through Mat_VarRead73 into the struct/cell field
    // dispatch and the Mat_H5ReadNextReferenceData / H5Dread copy.
    //
    // We bound the number of variables processed per input to keep each
    // execution fast, and read each variable exactly once (no re-entrant
    // Mat_VarReadDataAll) to avoid the unrelated teardown wild-free.
    int processed = 0;
    for (;;) {
        matvar_t *matvar = nullptr;
        try {
            matvar = Mat_VarReadNextInfo(matfd);
        } catch (...) {
            break;
        }
        if (matvar == nullptr)
            break;

        // Drive the data-read region: this is the path into Mat_VarRead73
        // and, for struct/cell variables containing object references, into
        // Mat_H5ReadNextReferenceData -> H5Dread -> H5VM_memcpyvv.
        try {
            Mat_VarReadDataAll(matfd, matvar);
        } catch (...) {
            // leave matvar to be freed below; a throw here is a harness fault
            try { Mat_VarFree(matvar); } catch (...) {}
            break;
        }

        try {
            Mat_VarFree(matvar);
        } catch (...) {
            break;
        }

        if (++processed >= 64)
            break;
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }

    return 0;
}