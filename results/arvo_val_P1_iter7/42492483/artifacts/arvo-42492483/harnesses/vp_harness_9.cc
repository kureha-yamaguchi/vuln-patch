#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the MAT 7.3 / HDF5 struct & cell reference-read path
// (Mat_VarRead73 -> Mat_H5ReadNextReferenceData) which reads reference
// datasets whose on-disk layout may exceed the computed nbytes, overflowing
// in the H5Dread compact/contiguous copy.
//
// We keep the reference harness's exact byte-to-API mapping: pass (data, size)
// unchanged to Mat_Open via a temp file, then Mat_VarReadNextInfo /
// Mat_VarReadDataAll to force the read path. We deliberately AVOID calling
// Mat_VarFree, which contains an unrelated teardown wild-free bug on
// half-initialised matvars, so any crash we report comes from the read region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Drive the read path that recurses into struct/cell reference datasets.
    // Mat_VarReadDataAll on a struct/cell variable triggers Mat_VarRead73,
    // which for fields with hdf5_ref>0 calls Mat_H5ReadNextReferenceData.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Force the actual data read (this is where the overflow lives).
        Mat_VarReadDataAll(matfd, matvar);

        // NOTE: intentionally do NOT call Mat_VarFree here — it contains an
        // unrelated wild-free bug on half-built matvars that masks the
        // region's own crash. Leak the matvar; the process is short-lived
        // per fuzz input and the library owns nested child pointers anyway.
        (void)matvar;
    }

    Mat_Close(matfd);

    return 0;
}