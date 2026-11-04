#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: drive contiguous-layout HDF5 dataset reads through matio's
// name-based read path (Mat_GetDir -> Mat_VarRead by name -> ReadData ->
// Mat_VarRead73 -> H5Dread -> H5D__contig_read / H5D__scatgath_read).
//
// The reference harness and prior harnesses reach Mat_VarRead73 only via the
// Mat_VarReadNextInfo streaming path. This harness instead opens the
// directory, enumerates variable names, and issues Mat_VarRead(mat, name)
// per name. That is the "index-open" route into ReadData, exercising a
// different caller chain (Mat_GetDir list -> name lookup -> ReadData) into the
// same contiguous/compact read helpers where the dims-vs-layout mismatch
// overflows the destination buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Mapping preserved: bytes become the on-disk MAT/HDF5 file verbatim,
    // exactly as the reference harness feeds (data, size) into Mat_Open via a
    // temp file. The recorded PoC is therefore a valid seed; libFuzzer mutates
    // the HDF5 dataspace/layout fields embedded in the payload freely.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Enumerate variable names via the directory API. This populates the
    // internal directory (distinct from the Mat_VarReadNextInfo cursor path),
    // then we read each variable by name.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        // Bound the number of named reads so per-input work stays small and the
        // fuzzer keeps a high exec rate. The fuzzer still varies which names
        // exist via the mutated HDF5 object headers.
        size_t limit = n;
        if (limit > 64)
            limit = 64;

        for (size_t i = 0; i < limit; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Name-based full read: ReadData -> Mat_VarRead73 -> H5Dopen/
            // H5Dread of a (possibly contiguous-layout) dataset. If the
            // dataset's dataspace extent exceeds the computed nbytes, the
            // same memcpy overflow family as the PoC is reached via the
            // contiguous read path.
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}