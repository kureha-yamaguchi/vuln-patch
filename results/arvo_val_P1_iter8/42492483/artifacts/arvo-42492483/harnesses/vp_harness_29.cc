#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: Mat_VarDuplicate — it does
//   out->dims = malloc(in->rank * sizeof(*out->dims));
//   memcpy(out->dims, in->dims, in->rank * sizeof(*out->dims));
// trusting in->rank as both the allocation size and the copy count.
// If a parsed matvar has a rank that is inconsistent with the actually
// allocated dims buffer (rank parsed from file vs dims length), the memcpy
// reads out of bounds. We open the real MAT file, obtain matvars via the
// public info API, and duplicate each one -- exercising this memcpy on
// attacker-influenced rank/dims. We also read the data (the PoC's own route)
// before duplicating so the PoC still drives the known overflow path, and so
// on the fixed build the whole exploration runs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Route into the H6 region: duplicate the freshly-parsed info-only
        // matvar. This exercises Mat_VarDuplicate's rank-driven dims memcpy
        // BEFORE we touch the data, so the duplicate's buffer sizing is
        // driven by the fuzzer-controlled rank/dims fields.
        matvar_t* dup = Mat_VarDuplicate(matvar, 0);
        if (dup != nullptr) {
            // We own this duplicate exclusively (shallow copy of an
            // info-only matvar: no field/data arrays have been populated
            // yet, so freeing it does not touch library-owned read data).
            Mat_VarFree(dup);
        }

        // Anchor: drive the same bytes down the PoC's own path
        // (Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 -> H5Dread).
        Mat_VarReadDataAll(matfd, matvar);

        // Now the matvar carries its data/dims; duplicate again. This time
        // Mat_VarDuplicate copies dims sized by in->rank over the dims buffer
        // that the reader allocated, exercising the same memcpy with the
        // post-read rank/dims state.
        matvar_t* dup2 = Mat_VarDuplicate(matvar, 0);
        if (dup2 != nullptr) {
            Mat_VarFree(dup2);
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}