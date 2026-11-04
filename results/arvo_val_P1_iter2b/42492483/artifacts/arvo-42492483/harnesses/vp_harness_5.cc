#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-route harness for the H5Dread/H5VM_memcpyvv heap-buffer-overflow
// reached via Mat_VarRead73. The reference harness reaches Mat_VarRead73 only
// through Mat_VarReadNextInfo + Mat_VarReadDataAll (the sequential iterator
// path). This harness instead opens the NAME-BASED public route:
//   Mat_GetDir -> Mat_VarReadInfo(name) / Mat_VarReadData(name) / Mat_VarRead(name)
// which goes through the static ReadData() route-in (src/mat.c:65) that no
// accepted harness exercises, before landing in the same Mat_VarRead73 region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same byte-to-API mapping as the reference harness: the raw bytes become a
    // temp .mat file handed straight to Mat_Open. No prefix consumed, no
    // re-encoding, so the recorded PoC remains a valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable names via the public directory API.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Route 1: read the variable's info by name, then read its data by
            // name. Mat_VarReadData drives ReadData() -> Mat_VarRead73 along a
            // path the iterator-based harness never takes.
            matvar_t *info = Mat_VarReadInfo(matfd, name);
            if (info != nullptr) {
                // Oracle: nbytes must be consistent with dims * data_size for
                // any correct implementation. A declared element count that
                // overflows or disagrees with nbytes is exactly the kind of
                // size confusion that feeds the overflowing memcpy in
                // H5D__compact_readvv. Only check when data_size is known and
                // rank/dims are present; guard against zero to avoid false
                // positives on empty variables.
                if (info->rank > 0 && info->dims != nullptr &&
                    info->data_size > 0 && info->nbytes > 0) {
                    size_t nelems = 1;
                    bool overflow = false;
                    for (int d = 0; d < info->rank; d++) {
                        size_t dim = info->dims[d];
                        if (dim != 0) {
                            if (nelems > (size_t)-1 / dim) {
                                overflow = true;
                                break;
                            }
                            nelems *= dim;
                        } else {
                            nelems = 0;
                            break;
                        }
                    }
                    if (!overflow && nelems != 0) {
                        size_t ds = (size_t)info->data_size;
                        if (nelems <= (size_t)-1 / ds) {
                            size_t expected = nelems * ds;
                            // For complex data nbytes covers both parts; only
                            // flag the real (non-complex) mismatch to stay
                            // sound across both layouts.
                            if (!info->isComplex &&
                                expected != (size_t)info->nbytes) {
                                fprintf(stderr,
                                    "[oracle:nbytes-dims-mismatch] "
                                    "dims*data_size=%zu but nbytes=%zu\n",
                                    expected, (size_t)info->nbytes);
                                std::abort();
                            }
                        }
                    }
                }

                // Now actually pull the data by name through the same handle.
                // This is the anchored call that lands in Mat_VarRead73 for
                // numeric/char classes via the name-based read path.
                Mat_VarReadData(matfd, info, nullptr, nullptr, nullptr);
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // Route 2: the all-in-one name-based read, a distinct public entry
            // that also funnels through ReadData() -> Mat_VarRead73.
            Mat_Rewind(matfd);
            matvar_t *full = Mat_VarRead(matfd, name);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }

            Mat_Rewind(matfd);
        }
    }

    Mat_Close(matfd);
    return 0;
}