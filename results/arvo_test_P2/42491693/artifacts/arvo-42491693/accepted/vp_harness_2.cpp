#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Direct route into the touched Mat_H5ReadGroupInfo / Mat_H5ReadNextReferenceData
// region: instead of the generic "ReadNextInfo -> ReadDataAll once" loop, we
// enumerate the directory, call Mat_VarGetSize before reading (which walks the
// variable's field/cell tree built from the group info), then call
// Mat_VarReadDataAll, and finally RE-read the same variable's data a second
// time. The double data-read re-enters the H5 group / reference branch with the
// field-pointer array (the calloc-vs-malloc buffer from the fix) already
// populated, exercising fields[i] dereferences that uninitialized/stale state
// can corrupt -- a path the reference harness (single read) never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Walk the directory first -- this triggers Mat_VarReadNextInfo for every
    // variable, driving Mat_H5ReadNextReferenceInfo -> Mat_H5ReadGroupInfo.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);
    (void)dir;

    Mat_Rewind(mat);

    // Iterate info records; for each one, probe size (tree walk), read data,
    // probe size again, then read data a SECOND time to re-enter the reference
    // / group branch with field arrays already allocated.
    unsigned guard = 0;
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        if (++guard > 4096u) {
            Mat_VarFree(matvar);
            break;
        }

        // Size computation before reading: exercises Mat_MulDims over dims and
        // the field/cell children parsed from group info.
        Mat_VarGetSize(matvar);

        // First data read: ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
        Mat_VarReadDataAll(mat, matvar);

        // Re-probe size now that data/fields are populated.
        Mat_VarGetSize(matvar);

        // Second data read on the same variable: re-enters the H5 group /
        // reference-data branch with the field pointer array (the calloc'd
        // buffer touched by the fix) already in place -- sibling route that
        // double-walks fields[i] and may dereference stale/uninitialized slots.
        Mat_VarReadDataAll(mat, matvar);

        Mat_VarGetSize(matvar);

        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}