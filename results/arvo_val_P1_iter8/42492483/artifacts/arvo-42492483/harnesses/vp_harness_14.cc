#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping for the PoC exactly:
    // write (data,size) verbatim to a temp file and Mat_Open it RDONLY.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr) {
        return 0;
    }

    // NEW ROUTE (H3): obtain variable names from the directory, then read each
    // variable BY NAME via Mat_VarRead(), which dispatches through the internal
    // ReadData() -> Mat_VarRead73() path -- a different entry point than the
    // reference harness's Mat_VarReadNextInfo/Mat_VarReadDataAll route.
    size_t n = 0;
    char** dir = nullptr;
    try {
        dir = Mat_GetDir(matfd, &n);
    } catch (...) {
        Mat_Close(matfd);
        return 0;
    }

    if (dir != nullptr && n > 0) {
        // Copy the names out first: driving reads may invalidate internal state.
        std::vector<std::string> names;
        names.reserve(n);
        for (size_t i = 0; i < n; i++) {
            if (dir[i] != nullptr)
                names.push_back(std::string(dir[i]));
        }

        for (size_t i = 0; i < names.size(); i++) {
            matvar_t* matvar = nullptr;
            try {
                // Mat_VarRead reads the full data for the named variable,
                // routing through ReadData -> Mat_VarRead73 (the region under
                // test). The dims/nbytes allocated here are trusted against the
                // HDF5 dataset size copied by H5Dread/H5VM_memcpyvv.
                matvar = Mat_VarRead(matfd, names[i].c_str());
            } catch (...) {
                // A thrown exception aborts the process as a harness fault;
                // swallow and stop driving further on this file.
                return 0;
            }

            if (matvar != nullptr) {
                try {
                    Mat_VarGetSize(matvar);
                } catch (...) {
                    // leave matvar owned by library; just stop.
                    return 0;
                }
                try {
                    Mat_VarFree(matvar);
                } catch (...) {
                    return 0;
                }
            }
        }
    }

    // Also exercise the info-then-read-by-name path for the first variable,
    // which goes through Mat_VarReadInfo before the ReadData dispatch.
    if (dir != nullptr && n > 0 && dir[0] != nullptr) {
        matvar_t* info = nullptr;
        try {
            info = Mat_VarReadInfo(matfd, dir[0]);
        } catch (...) {
            Mat_Close(matfd);
            return 0;
        }
        if (info != nullptr) {
            try {
                // Read data into the already-parsed info structure via the
                // generic ReadData dispatcher.
                Mat_VarReadDataAll(matfd, info);
            } catch (...) {
                return 0;
            }
            try {
                Mat_VarFree(info);
            } catch (...) {
                return 0;
            }
        }
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
        return 0;
    }

    return 0;
}