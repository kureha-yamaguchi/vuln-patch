#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-route harness.
//
// Root cause (from the crash report): Mat_VarRead73() trusts the HDF5
// dataset's on-disk layout/dimensions to size malloc(matvar->nbytes), but
// H5Dread()/H5D__compact_readvv() then memcpy a length taken from a DIFFERENT
// (attacker-controlled) layout field, overrunning the heap buffer. The
// reference harness reaches Mat_VarRead73 only through
// Mat_VarReadDataAll()/Mat_VarReadNextInfo().
//
// This harness opens a DIFFERENT public route into the SAME region:
//   - It uses Mat_VarReadInfo(name) / Mat_VarRead(name) (lookup-by-name entry
//     points) instead of only the sequential Mat_VarReadNextInfo() stream.
//   - It drives Mat_VarReadData() with an explicit hyperslab (start/stride/
//     edge) which is a call path the generic harness never exercises; this
//     reaches ReadData() -> Mat_VarRead73 with partial-read state.
//   - The variable names are harvested from the file's own directory so the
//     fuzzed bytes stay meaningful on the fixed build.
//
// The PoC bytes are still fed to the API exactly as the reference harness does
// (raw file contents via a temp file, no prefix / re-encoding), so the seed
// remains valid.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the directory: this gives us variable names to drive the
    // by-name public entry points (a route the reference harness never takes).
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Route 1: read only the info via the by-name entry point, then
            // pull all data through Mat_VarReadDataAll on that handle. This
            // reaches ReadData() -> Mat_VarRead73 by a different lookup path.
            matvar_t *vinfo = Mat_VarReadInfo(matfd, name);
            if (vinfo != nullptr) {
                // Route 1a: explicit hyperslab read. Build a start/stride/edge
                // request from the variable's own declared rank/dims so the
                // call is well-formed, then let Mat_VarReadData drive the HDF5
                // read with a non-trivial selection.
                int rank = vinfo->rank;
                if (rank > 0 && rank <= 32 && vinfo->dims != nullptr) {
                    std::vector<int> start(rank, 0);
                    std::vector<int> stride(rank, 1);
                    std::vector<int> edge(rank, 1);
                    for (int d = 0; d < rank; d++) {
                        size_t dim = vinfo->dims[d];
                        edge[d] = (dim > 0) ? (int)(dim > 1 ? dim : 1) : 1;
                    }
                    // Allocate the data buffer matio expects for a partial read.
                    Mat_VarReadData(matfd, vinfo,
                                    start.data(), stride.data(), edge.data());
                } else {
                    // No usable dims: fall back to full data read on this
                    // handle (still the by-name route).
                    Mat_VarReadDataAll(matfd, vinfo);
                }
                Mat_VarGetSize(vinfo);
                Mat_VarFree(vinfo);
            }

            // Route 2: full by-name read (Mat_VarRead opens info + data in one
            // shot through its own internal path), distinct from the
            // sequential-next path of the reference harness.
            matvar_t *vfull = Mat_VarRead(matfd, name);
            if (vfull != nullptr) {
                Mat_VarGetSize(vfull);
                Mat_VarFree(vfull);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}