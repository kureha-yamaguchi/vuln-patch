#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Drive the PoC bytes into the same mat73 reference-read region, but via a
// DIFFERENT public route than the reference harness:
//   Mat_GetDir -> Mat_VarRead(mat, name)  (read-by-name path)
// instead of the reference harness's Mat_VarReadNextInfo + Mat_VarReadDataAll.
//
// Mat_VarRead(mat, name) resolves the variable through Mat_VarReadInfo and then
// ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData, so the same root
// cause (unchecked cells[i]/fields[i]->internal->id dereference on crafted HDF5
// reference data) is reachable along a path the recorded fix did not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC bytes-to-API mapping identical to the reference harness:
    // the raw input is written verbatim to a temp file and opened as a MAT file.
    FuzzerTemporaryFile temp_file(data, size);
    const char *fname = temp_file.filename();

    mat_t *mat = Mat_Open(fname, MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Enumerate the directory of variable names. This drives the same parsed
    // state but exercises Mat_GetDir and the read-by-name entry point.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Use a byte from the fuzz input to pick which directory entry to
        // target first, so mutations steer across variables.
        size_t start = 0;
        if (size > 0) {
            start = (size_t)data[0] % ndir;
        }

        for (size_t k = 0; k < ndir; k++) {
            size_t idx = (start + k) % ndir;
            const char *name = dir[idx];
            if (name == nullptr) {
                continue;
            }

            // NEW ROUTE: read the variable by name. This goes through
            // Mat_VarReadInfo -> ReadData -> Mat_VarRead73 ->
            // Mat_H5ReadNextReferenceData, a distinct entry path into the
            // crash region.
            matvar_t *mv = Mat_VarRead(mat, name);
            if (mv == nullptr) {
                continue;
            }

            size_t sz1 = Mat_VarGetSize(mv);

            // Metamorphic / consistency oracle: reading the SAME named
            // variable a second time from the same file must report the same
            // computed size. A correct implementation is deterministic for a
            // read-only file; a divergence signals memory corruption or state
            // bleed in the reference-read path that no sanitizer flags on its
            // own.
            Mat_Rewind(mat);
            matvar_t *mv2 = Mat_VarRead(mat, name);
            if (mv2 != nullptr) {
                size_t sz2 = Mat_VarGetSize(mv2);
                if (sz1 != sz2) {
                    fprintf(stderr,
                            "[oracle:read_by_name_size] size differs across "
                            "repeated reads of '%s': %zu vs %zu\n",
                            name, sz1, sz2);
                    std::abort();
                }
                Mat_VarFree(mv2);
            }

            Mat_VarFree(mv);

            // Limit work per input so the fuzzer stays responsive.
            if (k >= 7) {
                break;
            }
            Mat_Rewind(mat);
        }
    }

    Mat_Close(mat);
    return 0;
}