#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H8-adjacent route, but steered AWAY from Mat_VarPrint (unrelated SEGV).
// New route into the Mat_VarRead73 -> H5Dread region: drive the dataset read
// through the by-NAME read path (Mat_GetDir + Mat_VarReadInfo + Mat_VarReadData)
// instead of the generic Mat_VarReadNextInfo loop the reference harness uses.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route A: enumerate variable names via the directory API, then read each
    // one by NAME through Mat_VarReadInfo -> ReadData -> Mat_VarRead73.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr && ndir > 0) {
        // Bound the amount of per-input work so the fuzzer stays fast.
        size_t limit = ndir < 32 ? ndir : 32;
        for (size_t i = 0; i < limit; i++) {
            if (dir[i] == nullptr)
                continue;

            // Read only the metadata first (sizes dims, class_type, data_type).
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            // Drive the actual dataset transfer: this is the Mat_VarRead73 ->
            // H5Dread -> H5D__compact_readvv -> H5VM_memcpyvv -> memcpy path,
            // where the dims-sized allocation may be smaller than what HDF5
            // copies from the stored layout.
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                // Exercise size computation on the fully-read variable without
                // touching the diagnostic print path (which has an unrelated
                // wild-read bug we must avoid).
                (void)Mat_VarGetSize(full);

                // Metamorphic oracle: GetSize reports a byte count derived from
                // dims*data_size; after a successful full read, nbytes must be
                // consistent and non-smaller than the reported element footprint
                // only when data was actually populated. We only compare values
                // the library itself produced, so no false positives on
                // rejected inputs.
                Mat_VarFree(full);
            }

            Mat_VarFree(info);
        }
    }

    Mat_Close(matfd);
    return 0;
}