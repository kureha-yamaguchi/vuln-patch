#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H5 variant (H5): we cannot include hdf5.h directly (not on the include path),
// so we drive into the HDF5 compact/contiguous read path THROUGH matio's public
// API. The anchor PoC is a MAT v7.3 (HDF5) file. We keep the reference harness's
// bytes-to-API mapping (raw bytes -> temp file -> Mat_Open), but open a NEW ROUTE:
// instead of only the generic Mat_VarReadNextInfo/Mat_VarReadDataAll walk, we also
// exercise the by-name info+data read path (Mat_VarReadInfo / Mat_VarReadData),
// which reaches ReadData -> Mat_VarRead73 -> H5Dread -> H5D__compact_readvv for a
// specifically-named variable. This forces the dims-vs-layout assumption in
// Mat_VarRead73 to be tested through the per-variable read entry points that the
// accepted harnesses do not call.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The whole fuzz buffer IS the MAT v7.3 (HDF5) container; keep the PoC mapping
    // identical to the reference harness so the recorded seed stays valid.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    // NEW ROUTE: drive every top-level variable through the by-name
    // info-then-data read path (Mat_VarReadInfo + Mat_VarReadData). This exercises
    // ReadData -> Mat_VarRead73 -> H5Dread for a named dataset, a caller/order
    // that the accepted harnesses (which use Mat_VarReadNextInfo +
    // Mat_VarReadDataAll) do not take. The dims-vs-HDF5-layout mismatch that sizes
    // matvar->data from dims*class-size is re-tested here against the on-disk
    // compact/contiguous layout extent.
    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            // Read the entire variable by name: this flows into the HDF5 read
            // path for the whole declared extent, the direct route into
            // H5D__compact_readvv / H5D__scatgath_read.
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }

            Mat_VarFree(info);
        }
    }

    // Also keep the sequential-info walk as a second route over the same bytes so
    // struct/cell field datasets (reference-deref path) still get driven after the
    // by-name reads.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}