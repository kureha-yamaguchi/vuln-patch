#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: reach ReadData (the v7.3 route-in to Mat_VarRead73) through the
// named-lookup / partial-read public entry points that the accepted
// harnesses do NOT use:
//   - Mat_GetDir   (enumerate variable names)
//   - Mat_VarReadInfo(mat, name)       -> populates matvar metadata
//   - Mat_VarReadData(mat, matvar, ...) -> routes through ReadData -> Mat_VarRead73
//   - Mat_VarReadDataLinear            -> alternate partial-read route into ReadData
//
// These establish matvar->dims / class / nbytes and then drive the HDF5 read,
// exercising the same dims-vs-layout assumption via a distinct caller chain
// (named open path, not the sequential Mat_VarReadNextInfo path).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve one control byte that selects which named-read route we drive,
    // and give libFuzzer the whole range of that selector.
    const uint8_t route = data[0];

    // The remainder (including the carved selector byte) is still handed to
    // the library as the raw MAT container exactly as the reference harness
    // does: no re-encoding, no length prefix. The recorded PoC therefore
    // remains a valid seed (the header bytes still begin the file).
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate variable names via the directory API. This is the index-open
    // path: it forces matio to parse the HDF5 group structure and record the
    // hdf5_name for each top-level variable, which is exactly what makes the
    // subsequent named read take the H5Dopen(fid, hdf5_name, ...) branch in
    // Mat_VarRead73.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Named metadata open -> sets dims / class_type / data_type /
            // rank but does NOT yet read the data buffer. This is a distinct
            // entry point from Mat_VarReadNextInfo.
            matvar_t *matvar = Mat_VarReadInfo(matfd, name);
            if (matvar == nullptr)
                continue;

            // Now drive the data read through a route selected by the fuzzer.
            // Each of these ultimately flows through ReadData() for the v7.3
            // handler, which calls Mat_VarRead73 -> H5Dopen/H5Dread, where the
            // malloc(nbytes)-vs-layout-extent mismatch overflows.
            switch (route % 3) {
                case 0: {
                    // Partial hyperslab read. Build start/stride/edge arrays
                    // sized to the variable's rank; the library clamps/uses
                    // these against dims, and the read still copies by layout.
                    int rank = matvar->rank;
                    if (rank > 0 && rank <= 32 && matvar->dims != nullptr) {
                        std::vector<int> start(rank, 0);
                        std::vector<int> stride(rank, 1);
                        std::vector<int> edge(rank, 1);
                        for (int r = 0; r < rank; r++) {
                            // Read the full declared extent in each dim so the
                            // read path exercises the full dataset copy.
                            size_t d = matvar->dims[r];
                            if (d == 0)
                                d = 1;
                            if (d > 0x7fffffff)
                                d = 0x7fffffff;
                            edge[r] = (int)d;
                        }
                        Mat_VarReadData(matfd, matvar,
                                        start.data(), stride.data(), edge.data());
                    } else {
                        // Rank we can't shape: fall back to full read so the
                        // named-open variable still drives the HDF5 read path.
                        Mat_VarReadDataAll(matfd, matvar);
                    }
                    break;
                }
                case 1: {
                    // Linear partial read: a different public partial-read
                    // entry point into ReadData. Carve start/stride/edge from
                    // the trailing fuzz bytes so the fuzzer owns them.
                    int lstart  = (int)(data[1]);
                    int lstride = (int)(data[2] | 1);  // avoid stride 0
                    int ledge   = (int)((data[3] << 8) | data[4]);
                    if (ledge <= 0)
                        ledge = 1;
                    Mat_VarReadDataLinear(matfd, matvar, lstart, lstride, ledge);
                    break;
                }
                default: {
                    // Full data read of the named variable (distinct from the
                    // sequential-info path used by the accepted harnesses).
                    Mat_VarReadDataAll(matfd, matvar);
                    break;
                }
            }

            // Exercise the size accounting that depends on dims/class too.
            Mat_VarGetSize(matvar);

            Mat_VarFree(matvar);
        }
    }

    // Also drive one by-name full read via Mat_VarRead, routing through
    // ReadData once more for the first named variable (named-read path).
    if (dir != nullptr && ndir > 0 && dir[0] != nullptr) {
        Mat_Rewind(matfd);
        matvar_t *v = Mat_VarRead(matfd, dir[0]);
        if (v != nullptr)
            Mat_VarFree(v);
    }

    Mat_Close(matfd);
    return 0;
}