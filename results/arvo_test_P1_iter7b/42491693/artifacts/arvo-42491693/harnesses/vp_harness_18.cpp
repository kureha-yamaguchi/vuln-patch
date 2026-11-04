#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H5 reference-data read region (H5 H5-ref path via Mat_VarRead73).
// Anchor: feed the PoC bytes to Mat_Open exactly as the reference harness
// does (whole file, no prefix, no re-encoding) via a temporary file.
//
// New route (H5): instead of only the generic MatioRead walk
// (Mat_VarReadNextInfo -> Mat_VarReadDataAll), this harness enumerates the
// directory names with Mat_GetDir and drives each variable through the
// public by-name entry point Mat_VarRead(mat, name). That path reaches
// ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData through
// Mat_VarReadInfo-produced state rather than the GetDir/Rewind/NextInfo
// path, exercising Mat_VarRead / Mat_GetDir which no accepted harness calls.

// The matio public C API is exposed through matio_wrap.h's include of matio.h.
extern "C" {
mat_t    *Mat_Open(const char *matname, int mode);
int       Mat_Close(mat_t *mat);
char    **Mat_GetDir(mat_t *mat, size_t *n);
matvar_t *Mat_VarRead(mat_t *mat, const char *name);
void      Mat_VarFree(matvar_t *matvar);
size_t    Mat_VarGetSize(matvar_t *matvar);
}

#ifndef MAT_ACC_RDONLY
#define MAT_ACC_RDONLY 0
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping exactly: whole input
    // becomes the MAT file, opened read-only by name.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Enumerate variable names from the directory and drive each one through
    // the by-name read path. This forces ReadData -> Mat_VarRead73 (and, for
    // cell/struct-of-references variables, Mat_H5ReadNextReferenceData) along
    // a different public entry point than Mat_VarReadNextInfo.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        // Bound the work per input so the fuzzer stays fast.
        size_t limit = n;
        if (limit > 64) {
            limit = 64;
        }
        for (size_t i = 0; i < limit; i++) {
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}