#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // New route-in: drive the directory enumeration, then read each variable
    // *by name* through Mat_VarRead(). Mat_VarRead() -> ReadData() ->
    // Mat_VarRead73() reaches the same HDF5 read region the reference harness
    // reaches only through Mat_VarReadDataAll(), but via the ReadData() path
    // that no accepted harness exercises.
    size_t n = 0;
    char** dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            // Mat_VarRead parses the variable info AND reads all data,
            // routing through ReadData() -> Mat_VarRead73().
            matvar_t* matvar = Mat_VarRead(matfd, dir[i]);
            if (matvar != nullptr) {
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    // Also exercise the info-only path followed by a by-name full read, so the
    // same parsed state is driven through a second entry point.
    Mat_Rewind(matfd);
    matvar_t* info = nullptr;
    while ((info = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (info->name != nullptr) {
            std::string name(info->name);
            Mat_VarFree(info);
            matvar_t* full = Mat_VarRead(matfd, name.c_str());
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        } else {
            Mat_VarFree(info);
        }
    }

    Mat_Close(matfd);

    return 0;
}