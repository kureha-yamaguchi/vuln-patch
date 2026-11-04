#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// This harness opens a NEW ROUTE into the touched region (Mat_H5ReadGroupInfo
// path for struct/cell variables) by using Mat_VarRead on named variables
// obtained from Mat_GetDir, rather than the generic Mat_VarReadNextInfo loop
// that the reference harness drives. It also exercises Mat_VarGetStructFieldnames
// and walks into the variable's structure before and after a full read, giving
// the fuzzer a different, re-entrant path through Mat_VarRead73 /
// Mat_H5ReadNextReferenceData / Mat_H5ReadGroupInfo.

static void probe_var(mat_t *mat, matvar_t *var) {
    if (var == nullptr)
        return;

    // Touch structure fieldnames (drives the MATLAB_fields / group-info path
    // on struct variables).
    char *const *names = Mat_VarGetStructFieldnames(var);
    (void)names;

    // Read all data: this is the anchor that reaches Mat_VarRead73 ->
    // Mat_H5ReadNextReferenceData and, for struct/cell variables, the group-info
    // reader whose allocation the fix touched.
    Mat_VarReadDataAll(mat, var);

    Mat_VarGetSize(var);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Enumerate variables by name via the directory listing: a different public
    // entry point than the Mat_VarReadNextInfo loop in the reference harness.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;
            // Mat_VarRead parses the variable (info) AND reads its data in one
            // call, exercising the group-info / reference-data path for named
            // struct and cell variables.
            matvar_t *var = Mat_VarRead(mat, dir[i]);
            if (var != nullptr) {
                probe_var(mat, var);
                Mat_VarFree(var);
            }
        }
    }

    // Also sweep via the info iterator path, re-reading each variable to drive
    // the region re-entrantly on the same parsed file state.
    Mat_Rewind(mat);
    matvar_t *info = nullptr;
    while ((info = Mat_VarReadNextInfo(mat)) != nullptr) {
        probe_var(mat, info);
        Mat_VarFree(info);
    }

    Mat_Close(mat);
    return 0;
}