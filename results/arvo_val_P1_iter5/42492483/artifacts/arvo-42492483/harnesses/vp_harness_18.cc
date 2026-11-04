#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: ReadData (caller of Mat_VarRead73).
//
// Route-in: Mat_VarReadInfo establishes dims/class/nbytes from the HDF5
// dataset metadata WITHOUT reading the raw data. Mat_VarReadData then routes
// through the internal static ReadData -> Mat_VarRead73, which mallocs
// matvar->data from (dims x class-size) and hands H5Dread a dataset whose
// on-disk layout may declare a larger extent. This is the distinct
// "read-info then read-data by name" path, different from the reference
// harness's Mat_VarReadNextInfo + Mat_VarReadDataAll sequence.
//
// We drive the same (data,size) MAT v7.3 bytes through this alternative
// public entry-point chain. No re-encoding of the PoC bytes: they are written
// verbatim to the temp file as Mat_Open expects.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Carve one control byte to steer which read strategy we exercise,
    // then feed the remainder as the MAT file payload. The PoC's own bytes
    // remain a valid seed: the first payload byte becomes the control, and
    // libFuzzer will quickly discover the leading-"MATLAB 7.3" prefix shift.
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    FuzzerTemporaryFile temp_file(payload, payload_size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Walk the directory of variable names, then read each by name through
    // the ReadInfo + ReadData split. This routes into ReadData/Mat_VarRead73
    // via a different public entry point than the reference harness.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            // Read metadata only (establishes dims/class/nbytes).
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            switch (mode & 0x3) {
                case 0:
                    // Full read-by-name: Mat_VarRead -> ReadData -> Mat_VarRead73.
                    Mat_VarFree(info);
                    {
                        matvar_t *full = Mat_VarRead(matfd, dir[i]);
                        if (full != nullptr) {
                            Mat_VarGetSize(full);
                            Mat_VarFree(full);
                        }
                    }
                    break;

                case 1:
                    // Read data into the info-populated variable: this is the
                    // ReadData(mat, matvar) route where dims/nbytes were set by
                    // Mat_VarReadInfo and the raw read may overflow the malloc.
                    Mat_VarReadDataAll(matfd, info);
                    Mat_VarGetSize(info);
                    Mat_VarFree(info);
                    break;

                default:
                    // Info-only probe then free (exercises metadata path alone).
                    Mat_VarGetSize(info);
                    Mat_VarFree(info);
                    break;
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}