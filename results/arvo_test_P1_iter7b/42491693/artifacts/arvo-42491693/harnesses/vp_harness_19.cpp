#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Re-declare the small slice of the public matio API we call directly.
// These are the project's real public entry points (src/mat.h).
extern "C" {
mat_t *Mat_Open(const char *matname, int mode);
int Mat_Close(mat_t *mat);
char **Mat_GetDir(mat_t *mat, size_t *n);
int Mat_Rewind(mat_t *mat);
matvar_t *Mat_VarRead(mat_t *mat, const char *name);
void Mat_VarFree(matvar_t *matvar);
}

#ifndef MAT_ACC_RDONLY
#define MAT_ACC_RDONLY 0
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: write the raw
    // fuzz bytes to a temp file and hand that file to Mat_Open, just like
    // MatioRead() does. This makes the recorded PoC a valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // NEW ROUTE (H5): enumerate directory names and read each one by name via
    // the public Mat_VarRead entry point. For MAT 7.3 this drives
    // Mat_VarReadInfo -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData,
    // the same unchecked cell/field child-pointer dereference, but reached
    // through the named-variable path (Mat_VarRead), which MatioRead never uses.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);
    Mat_Rewind(mat);

    if (dir != nullptr && n != 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}