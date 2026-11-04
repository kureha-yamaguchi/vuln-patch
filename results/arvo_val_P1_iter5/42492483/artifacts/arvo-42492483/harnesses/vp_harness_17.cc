#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: reach ReadData (src/mat.c) / Mat_VarRead73 through the name-based,
// directory-driven read path (Mat_GetDir -> Mat_VarReadInfo -> Mat_VarReadData),
// a distinct caller chain from the reference harness's sequential
// Mat_VarReadNextInfo / Mat_VarReadDataAll route. This exercises the
// H5Dopen(hdf5_name) branch of Mat_VarRead73 rather than the id/ref branch,
// testing whether the dims-vs-layout mismatch is caught before the read when
// the variable is opened by name.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Keep the PoC's bytes-to-API mapping: the whole buffer is written to a
    // temp file and opened with Mat_Open, exactly as the reference harness.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate the directory. This populates the internal variable index
    // (names), which the name-based read path relies on.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    // Use a byte from the fuzz input to vary which variable we start from and
    // the read ordering, giving libFuzzer leverage over the traversal without
    // clamping the on-disk dims/layout fields (those live in the file bytes).
    size_t start = 0;
    if (n > 0) {
        start = (size_t)data[0] % n;
    }

    if (dir != nullptr && n > 0) {
        for (size_t k = 0; k < n; ++k) {
            size_t idx = (start + k) % n;
            const char *name = dir[idx];
            if (name == nullptr)
                continue;

            // Route-in #1: Mat_VarReadInfo opens the variable by name and
            // populates dims/class/nbytes via ReadData's info path. Then
            // Mat_VarReadData performs the actual HDF5 read for the 7.3 handler,
            // reaching Mat_VarRead73 -> H5Dopen(hdf5_name) -> H5Dread. This is
            // the name/index-open route the fix would validate at, distinct from
            // the sequential NextInfo route.
            matvar_t *info = Mat_VarReadInfo(matfd, name);
            if (info != nullptr) {
                Mat_VarReadData(matfd, info);
                // Touch computed metadata so a mismatch is observable even if
                // the read path is later hardened.
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // Route-in #2: Mat_VarRead combines info + data by name in a single
            // public call, another caller of ReadData with a different internal
            // ordering. Drive it for a subset to keep per-input work bounded.
            if ((k & 1u) == 0) {
                matvar_t *full = Mat_VarRead(matfd, name);
                if (full != nullptr) {
                    Mat_VarGetSize(full);
                    Mat_VarFree(full);
                }
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}