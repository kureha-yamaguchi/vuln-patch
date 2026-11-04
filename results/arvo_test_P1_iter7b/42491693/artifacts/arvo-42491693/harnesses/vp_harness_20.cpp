#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping exactly: the PoC bytes
    // become the file contents, unmodified, no prefix consumed, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // H5 route: enumerate directory names and drive each variable through the
    // public read-by-name entry point Mat_VarRead -> Mat_VarReadInfo ->
    // ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
    // This is a path the reference harness (which uses Mat_VarReadNextInfo +
    // Mat_VarReadDataAll) never takes, so the crash arrives through
    // Mat_VarReadInfo-produced state via the GetDir name list.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr) {
                continue;
            }
            // Mat_VarRead reads info + data for the named variable. For a MAT73
            // cell/struct-of-references variable this reaches the unchecked
            // cells[i]->internal->id / fields[i]->internal dereference.
            matvar_t *matvar = Mat_VarRead(mat, dir[i]);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    // Mirror the reference harness's second pass so the PoC still reaches the
    // exact faulting site through the NextInfo path as well, keeping the seed
    // valid while the new Mat_VarRead route above explores its own branch.
    Mat_Rewind(mat);
    matvar_t *nv = nullptr;
    while ((nv = Mat_VarReadNextInfo(mat)) != nullptr) {
        Mat_VarReadDataAll(mat, nv);
        Mat_VarFree(nv);
    }

    Mat_Close(mat);
    return 0;
}