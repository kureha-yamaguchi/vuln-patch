#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping exactly: the whole
    // (data,size) buffer becomes a temp file opened by Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // NEW ROUTE (H6): for each variable's metadata, exercise Mat_VarDuplicate.
    // Mat_VarDuplicate memcpy's in->dims using in->rank*sizeof as both the
    // allocation and the copy length while trusting in->rank parsed from the
    // file. We run this BEFORE the data-read path so that on a fixed build,
    // where the known H5Dread overflow is gone, this route still gets driven
    // by the fuzzer's mutations of the PoC.
    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Duplicate the info-only variable (data not yet loaded). This
        // exercises the rank/dims copy on a matvar whose rank came straight
        // from the file header.
        matvar_t* dup_info = Mat_VarDuplicate(matvar, 0);
        if (dup_info != nullptr) {
            // Re-duplicate the duplicate to drive the same copy again through
            // a matvar produced entirely by the library.
            matvar_t* dup2 = Mat_VarDuplicate(dup_info, 0);
            if (dup2 != nullptr) {
                Mat_VarFree(dup2);
            }
            Mat_VarFree(dup_info);
        }

        // Now load the data (this is the reference harness's anchor path that
        // reproduces the known crash on the vulnerable build).
        Mat_VarReadDataAll(matfd, matvar);

        // Duplicate again, this time with data present (opt=1 copies data),
        // so Mat_VarDuplicate's dims/rank copy runs on a fully populated
        // variable as well.
        matvar_t* dup_full = Mat_VarDuplicate(matvar, 1);
        if (dup_full != nullptr) {
            Mat_VarGetSize(dup_full);
            Mat_VarFree(dup_full);
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}