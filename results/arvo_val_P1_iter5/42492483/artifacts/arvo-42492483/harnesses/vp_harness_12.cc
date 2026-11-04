#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_VarRead73 numeric branch (MAT_C_DOUBLE..MAT_C_UINT8).
//
// Root cause: the v7.3 (HDF5) reader allocates matvar->data from
// dims*class-size but hands H5Dread a dataset whose on-disk layout declares a
// larger extent, so the compact/contiguous read memcpy overruns the buffer.
//
// New route vs. the reference harness: instead of the generic
// Mat_VarReadNextInfo / Mat_VarReadDataAll loop, this harness drives the input
// through the by-name path Mat_VarReadInfo -> Mat_VarRead (which internally
// dispatches to ReadData -> Mat_VarRead73). It walks the directory so each
// named variable is opened and read explicitly, and it re-reads variables via
// Mat_VarReadNext as a second, re-entrant pass over the same parsed state. This
// touches Mat_VarReadInfo / Mat_VarRead / Mat_VarReadNext on the numeric branch,
// a different caller chain into Mat_VarRead73 than the accepted set used.
//
// The fuzzer's whole-container mutations of the seeded v7.3 PoC supply the
// oversized HDF5 layout-size field and the alternate numeric MATLAB_class;
// we do not clamp any field — the raw bytes become the container directly, the
// same bytes-to-API mapping (file contents) the PoC was shaped for.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Keep the library's logging quiet / initialised once.
    static bool inited = false;
    if (!inited) {
        Mat_LogInit("matio_fuzzer");
        inited = true;
    }

    // Same bytes->file mapping as the reference harness; the PoC is a valid
    // seed because the container is written verbatim.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // First route: enumerate the directory and read each variable BY NAME.
    // Mat_VarReadInfo + Mat_VarRead drive ReadData -> Mat_VarRead73 for v7.3
    // files; the numeric class branch allocates malloc(nbytes) then H5Dread's
    // into it according to the dataset's on-disk layout.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Read info only (no data yet) ...
            matvar_t *info = Mat_VarReadInfo(matfd, name);
            if (info != nullptr) {
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // ... then the full by-name read, which hits the vulnerable
            // Mat_VarRead73 numeric branch for numeric classes.
            matvar_t *var = Mat_VarRead(matfd, name);
            if (var != nullptr) {
                Mat_VarGetSize(var);
                Mat_VarFree(var);
            }
        }
    }

    // Second, re-entrant route: sequential Mat_VarReadNext pass over the same
    // parsed container, exercising the data-reading path again from a different
    // entry point. This re-enters Mat_VarRead73 via a distinct caller.
    Mat_Rewind(matfd);
    matvar_t *nextvar = nullptr;
    while ((nextvar = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(nextvar);
        Mat_VarFree(nextvar);
    }

    Mat_Close(matfd);
    return 0;
}