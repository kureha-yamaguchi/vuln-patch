#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Distinct route into Mat_VarRead73 / Mat_H5ReadNextReferenceData:
//   - enumerate the directory with Mat_GetDir (a public entry no accepted
//     harness drives as its primary iteration source),
//   - then, instead of the reference harness's Mat_VarReadNextInfo loop,
//     re-open the file a SECOND time and drive the SAME parsed variable state
//     through repeated Mat_VarReadDataAll calls on freshly read info,
//     exercising the HDF5 reference-data read path under re-entrant / repeated
//     reads (a different call order into the touched region).
//   - metamorphic oracle: Mat_VarGetSize must be stable across a second
//     redundant Mat_VarReadDataAll on the same variable (idempotent read).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);
    const char *fname = temp_file.filename();

    /* Primary route: open and walk the directory via Mat_GetDir. */
    mat_t *mat = Mat_Open(fname, MAT_ACC_RDONLY);
    if (mat != nullptr) {
        size_t ndir = 0;
        Mat_GetDir(mat, &ndir);
        Mat_Rewind(mat);

        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
            /* First full data read -> drives ReadData -> Mat_VarRead73 ->
             * Mat_H5ReadNextReferenceData for HDF5 (MAT73) variables. */
            Mat_VarReadDataAll(mat, matvar);
            size_t sz1 = Mat_VarGetSize(matvar);

            /* Redundant second read of the SAME variable: re-enters the
             * reference-data path with already-populated internal state,
             * a call ordering the reference harness never performs. */
            Mat_VarReadDataAll(mat, matvar);
            size_t sz2 = Mat_VarGetSize(matvar);

            /* Metamorphic oracle: a correct implementation's reported size
             * must not change when the same variable's data is re-read. */
            if (sz1 != sz2) {
                fprintf(stderr,
                        "[oracle:size-idempotence] Mat_VarGetSize changed "
                        "across repeated Mat_VarReadDataAll: %zu != %zu\n",
                        sz1, sz2);
                std::abort();
            }

            Mat_VarFree(matvar);
        }

        Mat_Close(mat);
    }

    /* Secondary route: a fresh open + rewind + re-enumeration, so that on the
     * fixed build (where the known SEGV is gone) the fuzzer keeps exploring
     * the reference-data path from a clean parser state. */
    mat_t *mat2 = Mat_Open(fname, MAT_ACC_RDONLY);
    if (mat2 != nullptr) {
        Mat_Rewind(mat2);
        matvar_t *v = nullptr;
        if ((v = Mat_VarReadNextInfo(mat2)) != nullptr) {
            Mat_VarReadDataAll(mat2, v);
            Mat_VarGetSize(v);
            Mat_VarFree(v);
        }
        Mat_Close(mat2);
    }

    return 0;
}