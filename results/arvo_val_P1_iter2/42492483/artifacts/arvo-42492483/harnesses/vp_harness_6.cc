#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-route harness: instead of Mat_VarReadDataAll (whole-variable read),
// drive the same parsed state through Mat_VarReadData with explicit
// start/stride/edge slicing. This exercises the partial-read path into the
// same H5Dread / scatter-gather region (Mat_VarRead73 -> H5Dread -> memcpy)
// via a public entry point no accepted harness uses, and additionally through
// struct recursion reaches Mat_H5ReadNextReferenceData for reference datasets.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference byte-to-API mapping exactly: the whole buffer is the
    // MAT file, no prefix consumed, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        int rank = matvar->rank;

        if (rank > 0 && rank <= 32 && matvar->dims != nullptr) {
            // Build slicing descriptors from the real variable dimensions.
            // For each dimension read the full extent (edge = dim, start 0,
            // stride 1). This routes through Mat_VarReadData's sliced read
            // path -> ReadData -> Mat_VarRead73 -> H5Dread, a different entry
            // into the crash region than Mat_VarReadDataAll.
            std::vector<int> start(rank, 0);
            std::vector<int> stride(rank, 1);
            std::vector<int> edge(rank, 0);

            size_t total_elems = 1;
            int ok = 1;
            for (int i = 0; i < rank; i++) {
                size_t d = matvar->dims[i];
                if (d == 0) {
                    edge[i] = 0;
                } else if (d > (size_t)0x7fffffff) {
                    ok = 0;
                    break;
                } else {
                    edge[i] = (int)d;
                }
                // Overflow guard on the element product so we don't assert on
                // something the library would itself reject.
                if (d != 0) {
                    if (total_elems > ((size_t)-1) / d) {
                        ok = 0;
                        break;
                    }
                    total_elems *= d;
                }
            }

            if (ok) {
                // Allocate a destination buffer sized by the library's own
                // size accounting if available, else a conservative amount.
                size_t var_size = Mat_VarGetSize(matvar);
                size_t bufsz = var_size;
                if (bufsz == 0) {
                    bufsz = 1;
                }
                // Cap to avoid huge benign allocations drowning the fuzzer.
                if (bufsz <= (size_t)16 * 1024 * 1024) {
                    void *buf = malloc(bufsz);
                    if (buf != nullptr) {
                        // Public sliced-read entry point. This drives the
                        // actual data read (H5Dread path) distinct from the
                        // Mat_VarReadDataAll route the other harnesses use.
                        int rc = Mat_VarReadData(matfd, matvar, buf,
                                                 start.data(), stride.data(),
                                                 edge.data());

                        // Oracle: if the sliced read succeeded, the number of
                        // bytes the library claims it populated (nbytes) must
                        // not exceed the buffer we provided from its own size
                        // accounting. A correct implementation can never write
                        // more than the destination holds for a full-extent
                        // read.
                        if (rc == 0 && var_size > 0 &&
                            matvar->nbytes > bufsz) {
                            fprintf(stderr,
                                "[oracle:nbytes_gt_bufsz] nbytes=%zu bufsz=%zu\n",
                                (size_t)matvar->nbytes, bufsz);
                            std::abort();
                        }

                        free(buf);
                    }
                }
            }
        }

        // Also drive the linear-read public entry point, another distinct
        // route into Mat_VarRead73 / H5Dread for the same parsed variable.
        {
            size_t lin_size = Mat_VarGetSize(matvar);
            if (lin_size > 0 && lin_size <= (size_t)16 * 1024 * 1024) {
                void *lbuf = malloc(lin_size);
                if (lbuf != nullptr) {
                    // Read a bounded linear window.
                    int count = 1;
                    if (matvar->rank > 0 && matvar->dims != nullptr &&
                        matvar->dims[0] > 0 &&
                        matvar->dims[0] <= (size_t)0x7fffffff) {
                        count = (int)matvar->dims[0];
                    }
                    Mat_VarReadDataLinear(matfd, matvar, lbuf, 0, 1, count);
                    free(lbuf);
                }
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}