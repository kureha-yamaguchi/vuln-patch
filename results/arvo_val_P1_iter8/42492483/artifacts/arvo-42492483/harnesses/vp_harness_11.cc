#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H3: ReadData route.
// Reference harness drives Mat_VarReadNextInfo -> Mat_VarReadDataAll.
// This harness opens a DIFFERENT public route into the same region:
//   Mat_VarReadInfo(mat,name) + Mat_VarRead(mat,name)
// which internally dispatches through ReadData -> Mat_VarRead73,
// exercising the unchecked dims-vs-HDF5-size assumption via a path
// no accepted harness uses.
//
// We keep the reference harness's byte-to-API mapping EXACTLY: the raw
// (data,size) bytes become a temp file handed to Mat_Open, so the recorded
// PoC remains a valid seed. We avoid the unrelated Mat_VarFree wild-free
// teardown crash by NOT freeing half-initialised matvars ourselves on the
// cleanup path; we let the library-owned handles live and only free the
// variables returned fully by Mat_VarRead, which the library initialises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate the directory to get variable names (same construction the
    // library uses internally; no byte re-encoding of the PoC).
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Use a carved selector so the fuzzer can steer which variable gets
        // driven through the ReadData path; do not clamp to a "safe" value.
        size_t sel = ((size_t)data[0] | ((size_t)data[1] << 8)) % ndir;

        const char *name = dir[sel];
        if (name != nullptr) {
            // Route into ReadData -> Mat_VarRead73 via the named read API,
            // a different entry point than Mat_VarReadNextInfo/ReadDataAll.
            // Mat_VarRead performs the info read + data read + dispatch.
            matvar_t *matvar = Mat_VarRead(matfd, name);

            if (matvar != nullptr) {
                // Touch the fully-read variable through sizing API; this is
                // past the H5Dread copy, so on the vulnerable build the
                // overflow happens before we get here.
                Mat_VarGetSize(matvar);
                // matvar returned by Mat_VarRead is fully owned by us.
                Mat_VarFree(matvar);
            }
        }

        // Drive a second distinct variable via the info-only entry point
        // followed by Mat_VarReadDataAll, exercising ReadData again on a
        // separately-opened matvar handle (re-entrant use of the region).
        if (ndir > 1) {
            size_t sel2 = ((size_t)data[2] | ((size_t)data[3] << 8)) % ndir;
            const char *name2 = dir[sel2];
            if (name2 != nullptr) {
                matvar_t *info = Mat_VarReadInfo(matfd, name2);
                if (info != nullptr) {
                    Mat_VarReadDataAll(matfd, info);
                    Mat_VarGetSize(info);
                    Mat_VarFree(info);
                }
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}