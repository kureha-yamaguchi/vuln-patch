#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// Open a new route into the Mat_VarRead73 region via name-based info lookup
// (Mat_GetDir names -> Mat_VarReadInfo by name -> Mat_VarReadData hyperslab),
// which exercises H5Dopen/H5Gopen paths rather than the generic
// Mat_VarReadNextInfo iteration used by the reference harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable names from the directory.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            // Route 1: name-based info lookup -> read full data by name.
            // This drives H5Dopen(fid, hdf5_name, ...) in Mat_VarRead73,
            // a path distinct from the id-based iteration route.
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                // Build a hyperslab selection from the variable's own rank/dims
                // so Mat_VarReadData walks the slab-read path into the region.
                int rank = info->rank;
                if (rank > 0 && rank <= 32 && info->dims != nullptr) {
                    std::vector<int> start(rank, 0);
                    std::vector<int> stride(rank, 1);
                    std::vector<int> edge(rank, 1);
                    for (int r = 0; r < rank; r++) {
                        size_t d = info->dims[r];
                        edge[r] = (d > 0) ? (int)(d > 2 ? 2 : d) : 1;
                    }
                    Mat_VarReadData(matfd, info, start.data(), stride.data(),
                                    edge.data());
                }
                Mat_VarFree(info);
            }

            // Route 2: full read by name via Mat_VarRead (distinct entry point
            // from Mat_VarReadNext used by the reference harness).
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}