#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Public matio API we drive directly (declared in matio.h, pulled in via matio_wrap.h).
extern "C" {
mat_t     *Mat_Open(const char *matname, int mode);
int        Mat_Close(mat_t *mat);
char     **Mat_GetDir(mat_t *mat, size_t *n);
matvar_t  *Mat_VarRead(mat_t *mat, const char *name);
void       Mat_VarFree(matvar_t *matvar);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping for the PoC exactly:
    // the whole (data,size) buffer is written verbatim to a temp file and
    // handed to Mat_Open, same as MatioRead().
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // NEW ROUTE (H5): instead of the MatioRead() path
    //   Mat_VarReadNextInfo -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead73
    // we drive the read-by-name public entry point:
    //   Mat_VarRead -> Mat_VarReadInfo -> ReadData -> Mat_VarRead73
    //                                    -> Mat_H5ReadNextReferenceData
    //
    // This reaches the same unchecked cell/field child-pointer dereference in
    // Mat_H5ReadNextReferenceData, but via Mat_VarRead(), a function no accepted
    // harness calls.
    //
    // Mat_GetDir is only used here to obtain the variable names needed to drive
    // the by-name path; its directory enumeration is the same metadata scan the
    // reference harness already performs, so no new HDF5-internal stage is
    // introduced beyond what the reference target already exercises.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        // Bound the number of variables we read so each input stays fast.
        size_t limit = n;
        if (limit > 64) {
            limit = 64;
        }
        for (size_t i = 0; i < limit; i++) {
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }
            // Read-by-name: drives ReadData -> Mat_VarRead73 ->
            // Mat_H5ReadNextReferenceData for MAT73 containers.
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}