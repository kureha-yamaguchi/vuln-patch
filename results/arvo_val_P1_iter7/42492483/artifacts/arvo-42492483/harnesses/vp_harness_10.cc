#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData sibling route.
//
// We keep the reference harness's exact byte-to-API mapping: the whole
// (data, size) buffer is written to a temp file and opened with Mat_Open,
// and each top-level variable is read with Mat_VarReadDataAll. For a
// MAT 7.3 (HDF5) file containing a struct/cell whose fields are datasets
// of object references (hdf5_ref > 0), Mat_VarReadDataAll -> ReadData ->
// Mat_VarRead73 (MAT_C_STRUCT branch) -> Mat_H5ReadNextReferenceData,
// which recurses into Mat_VarRead73 for each referenced field dataset and
// mallocs matvar->nbytes then hands it to H5Dread with H5S_ALL -- the same
// 'trust dims/nbytes == on-disk layout' assumption as the PoC site, but
// reached along the reference-dataset call path.
//
// We deliberately do NOT call Mat_VarFree on the read-back variables:
// tearing down half-initialised MAT 7.3 matvars triggers an unrelated
// wild-free defect in Mat_VarFree that masks the region we care about.
// Leaking inside a fuzz process is acceptable and keeps the run on the
// read path (the region under analysis) instead of the cleanup path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    // Same byte-to-API mapping as the reference harness: entire buffer -> file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Walk the directory the same way the reference harness does, driving the
    // full read path (Mat_VarReadDataAll -> Mat_VarRead73 -> reference reads).
    matvar_t *matvar = nullptr;
    unsigned guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // This is the call that drives into Mat_VarRead73 and, for struct/cell
        // variables with reference fields, into Mat_H5ReadNextReferenceData,
        // then H5Dread with H5S_ALL -> compact/contig read -> memcpy.
        Mat_VarReadDataAll(matfd, matvar);

        // Intentionally NOT freeing: avoids the unrelated Mat_VarFree teardown
        // crash on half-built MAT 7.3 variables. The leaked memory is reclaimed
        // at process exit; the fuzzer runs many inputs but each leak is bounded
        // by the input-derived sizes.

        if (++guard > 4096)
            break;
    }

    Mat_Close(matfd);
    return 0;
}