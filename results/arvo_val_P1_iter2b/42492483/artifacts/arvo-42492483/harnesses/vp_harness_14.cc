#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-route harness.
//
// Root cause (from the crash report): Mat_VarRead73 sizes matvar->nbytes from
// matvar's class/dims (SafeMulDims / Mat_SizeOfClass), allocates that many
// bytes, and then hands the buffer to the HDF5 reader (H5Dread -> ... ->
// H5VM_memcpyvv/memcpy). The HDF5 dataset's own on-disk layout dictates how
// many bytes H5Dread copies, and nothing reconciles that count with the
// matio-computed allocation size -> heap-buffer-overflow READ inside memcpy.
//
// The accepted harness reaches this through Mat_VarReadNextInfo +
// Mat_VarReadDataAll. This harness opens a DIFFERENT public route into the same
// region: it enumerates variables via Mat_GetDir (the directory listing path),
// then reads each named variable with Mat_VarRead (which internally calls
// Mat_VarReadInfo -> ReadData -> Mat_VarRead73), and additionally drives the
// slab/linear reader entry points (Mat_VarReadData / Mat_VarReadDataLinear)
// that also feed H5Dread with a matio-sized buffer. These are distinct call
// sequences into Mat_VarRead73 / Mat_H5ReadData / H5Dread.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Route in through the directory listing rather than the Next-info walk.
    size_t n = 0;
    char** dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            // Named read: Mat_VarRead -> Mat_VarReadInfo -> ReadData ->
            // Mat_VarRead73 -> H5Dread. This is a different entry path than
            // Mat_VarReadNextInfo + Mat_VarReadDataAll.
            matvar_t* matvar = Mat_VarRead(matfd, dir[i]);
            if (matvar == nullptr)
                continue;

            // Also drive the partial/slab readers, which size a buffer from the
            // variable's dims and hand it to H5Dread as well.
            if (matvar->rank > 0 && matvar->dims != nullptr) {
                std::vector<int> start(matvar->rank, 0);
                std::vector<int> stride(matvar->rank, 1);
                std::vector<int> edge(matvar->rank, 0);

                size_t total = 1;
                bool ok = true;
                for (int d = 0; d < matvar->rank; d++) {
                    size_t dim = matvar->dims[d];
                    if (dim == 0) { ok = false; break; }
                    edge[d] = (int)(dim > 2 ? 2 : dim);
                    total *= (size_t)edge[d];
                    if (total > (1u << 20)) { ok = false; break; }
                }

                size_t elem = Mat_SizeOfClass(matvar->class_type);
                if (ok && elem > 0 && total > 0) {
                    size_t bufsz = total * elem;
                    if (matvar->isComplex) bufsz *= 2;
                    void* buf = malloc(bufsz);
                    if (buf != nullptr) {
                        // Linear and hyperslab readers: both feed H5Dread with
                        // a matio-sized destination buffer.
                        Mat_VarReadDataLinear(matfd, matvar, buf, 0, 1,
                                              (int)total);
                        Mat_VarReadData(matfd, matvar, buf, &start[0],
                                        &stride[0], &edge[0]);
                        free(buf);
                    }
                }
            }

            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    Mat_Close(matfd);
    return 0;
}