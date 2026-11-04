#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Oracle: for any correct read, nbytes must equal data_size * prod(dims)
// (with overflow-safe accumulation). A mismatch means the library computed a
// buffer size that disagrees with the shape it then used to read -- exactly the
// class of inconsistency behind the known H5 memcpy overflow.
static void check_nbytes_consistency(matvar_t *matvar) {
    if (matvar == nullptr) return;
    if (matvar->rank <= 0 || matvar->dims == nullptr) return;
    if (matvar->data == nullptr) return;         // nothing was read
    if (matvar->data_size <= 0) return;

    size_t expected = (size_t)matvar->data_size;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = (size_t)matvar->dims[i];
        if (d == 0) { expected = 0; break; }
        if (expected != 0 && d > (size_t)-1 / expected) { overflow = true; break; }
        expected *= d;
    }
    if (overflow) return;  // can't meaningfully compare

    // Complex data stores two components; matvar->nbytes may count one or both
    // depending on representation. Accept exact or 2x match to avoid false
    // positives on legitimate complex layouts.
    if (matvar->nbytes != expected &&
        !(matvar->isComplex && matvar->nbytes == 2 * expected) &&
        !(matvar->isComplex && 2 * matvar->nbytes == expected)) {
        fprintf(stderr,
                "[oracle:nbytes-shape] nbytes=%zu expected=%zu "
                "data_size=%d rank=%d isComplex=%d\n",
                (size_t)matvar->nbytes, expected, matvar->data_size,
                matvar->rank, matvar->isComplex);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: raw file content.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // NEW ROUTE 1: drive the directory + by-name read path (Mat_VarRead),
    // which reaches ReadData -> Mat_VarRead73 differently than
    // Mat_VarReadNextInfo + Mat_VarReadDataAll.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr) continue;
            Mat_Rewind(matfd);
            matvar_t *mv = Mat_VarRead(matfd, dir[i]);  // info + data in one call
            if (mv != nullptr) {
                check_nbytes_consistency(mv);
                Mat_VarGetSize(mv);
                Mat_VarFree(mv);
            }
        }
    }

    // NEW ROUTE 2: sequential full read via Mat_VarReadNext, another public
    // entry that performs the data read (ReadData -> Mat_VarRead73) in a single
    // call rather than the split info/data path of the reference harness.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        check_nbytes_consistency(matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}