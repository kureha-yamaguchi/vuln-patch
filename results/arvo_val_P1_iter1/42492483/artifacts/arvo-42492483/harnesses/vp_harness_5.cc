#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the Mat_VarRead73 -> H5Dread -> memcpy overflow.
//
// Root cause: Mat_VarRead73 sizes matvar->data from matvar->nbytes
// (derived from the dimensions / class in the file header via SafeMulDims),
// but then asks HDF5 to read the dataset into that buffer. If the HDF5
// dataset's actual element layout disagrees with the matio-computed nbytes,
// the H5Dread/compact-read memcpy copies more than was allocated. A sibling
// is any OTHER entry path that drives the same mismatch: partial reads,
// linear reads, repeated reads, re-reads of the same variable, and queries
// on the parsed variable metadata.
//
// Strategy: EXPLORE first (read metadata, drive partial/linear read entry
// points which route through ReadData -> Mat_VarRead73 with different
// hyperslab selections), then ANCHOR on the full read.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // First pass: metadata-only traversal (reach info parsing without the
    // anchored full read). Queries on parsed objects.
    {
        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            // Exercise metadata queries that do not yet allocate/read data.
            Mat_VarGetNumberOfFields(matvar);
            char * const *fieldnames = Mat_VarGetStructFieldnames(matvar);
            (void)fieldnames;

            // Drive partial / linear read entry points BEFORE the full read.
            // These route into ReadData -> Mat_VarRead73 with different
            // hyperslab selections, a different stack to the same memcpy.
            if (matvar->rank > 0 && matvar->rank <= 10 && matvar->dims != nullptr) {
                int rank = matvar->rank;

                std::vector<int> start(rank);
                std::vector<int> stride(rank);
                std::vector<int> edge(rank);
                int ok = 1;
                for (int i = 0; i < rank; i++) {
                    start[i] = 0;
                    stride[i] = 1;
                    // Read one element along each axis (clamp to dims).
                    if (matvar->dims[i] == 0) {
                        ok = 0;
                        break;
                    }
                    edge[i] = (matvar->dims[i] > 1) ? 1 : (int)matvar->dims[i];
                }

                if (ok) {
                    // Allocate a small destination; mismatch between the
                    // library-computed element size and our buffer is itself
                    // exercised by the library's own bounds logic.
                    size_t need = Mat_SizeOf(matvar->data_type);
                    if (need == 0) need = 8;
                    size_t total = need;
                    for (int i = 0; i < rank; i++) {
                        total *= (size_t)edge[i];
                    }
                    if (total > 0 && total < (size_t)64 * 1024 * 1024) {
                        void *buf = malloc(total);
                        if (buf != nullptr) {
                            Mat_VarReadData(matfd, matvar, buf, start.data(),
                                            stride.data(), edge.data());
                            free(buf);
                        }
                    }
                }

                // Linear read entry point: another distinct path into
                // ReadData -> Mat_VarRead73.
                {
                    int lstart = 0;
                    int lstride = 1;
                    int ledge = 1;
                    size_t esz = Mat_SizeOf(matvar->data_type);
                    if (esz == 0) esz = 8;
                    void *buf = malloc(esz);
                    if (buf != nullptr) {
                        Mat_VarReadDataLinear(matfd, matvar, buf, lstart,
                                              lstride, ledge);
                        free(buf);
                    }
                }
            }

            Mat_VarFree(matvar);
        }
        Mat_Rewind(matfd);
    }

    // Second pass: ANCHOR — the full read that reproduces the known path,
    // plus a size-consistency oracle. The oracle fires where no sanitizer
    // does: Mat_VarGetSize must agree with the library's own nbytes/dims
    // accounting for a successfully read variable.
    {
        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            // Capture the metadata-derived element count before reading.
            size_t declared_elems = 1;
            int have_dims = (matvar->rank > 0 && matvar->dims != nullptr);
            if (have_dims) {
                for (int i = 0; i < matvar->rank; i++) {
                    declared_elems *= (size_t)matvar->dims[i];
                }
            }

            int rc = Mat_VarReadDataAll(matfd, matvar);
            (void)rc;

            size_t sz = Mat_VarGetSize(matvar);
            (void)sz;

            // Oracle: if the read populated data and reported a positive
            // element-size, nbytes should be consistent with elems*data_size.
            // A genuine disagreement here means the library produced an
            // internally inconsistent object (the hallmark of the sizing bug)
            // without necessarily tripping ASan on this particular input.
            if (matvar->data != nullptr && matvar->data_size > 0 &&
                have_dims && declared_elems > 0) {
                // Guard against overflow in our own check.
                if (declared_elems <= (size_t)-1 / matvar->data_size) {
                    size_t expected = declared_elems * (size_t)matvar->data_size;
                    // matvar->nbytes is what the library allocated/copied into.
                    // For non-complex numeric/char data this should match.
                    if (matvar->class_type != MAT_C_STRUCT &&
                        matvar->class_type != MAT_C_CELL &&
                        !matvar->isComplex &&
                        matvar->nbytes != 0 &&
                        matvar->nbytes != expected) {
                        fprintf(stderr,
                            "[oracle:nbytes_dims_mismatch] nbytes=%zu "
                            "expected elems*data_size=%zu (elems=%zu "
                            "data_size=%zu class=%d)\n",
                            (size_t)matvar->nbytes, expected, declared_elems,
                            (size_t)matvar->data_size, (int)matvar->class_type);
                        std::abort();
                    }
                }
            }

            Mat_VarFree(matvar);
        }
    }

    Mat_Close(matfd);
    return 0;
}