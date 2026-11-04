#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: Mat_VarDuplicate
//
// Root cause under analysis: code paths that trust an attacker-controlled
// matvar->rank / matvar->dims when sizing an allocation and then copying into
// it. Mat_VarRead73 trusts dims-derived sizes against the HDF5 dataset size.
// Mat_VarDuplicate is a parallel site: it does
//     out->dims = malloc(in->rank * sizeof(*out->dims));
//     memcpy(out->dims, in->dims, in->rank * sizeof(*out->dims));
// trusting in->rank as both the allocation and the copy count. If a parsed
// matvar carries a rank whose dims buffer is shorter (or an inflated rank), the
// memcpy reads past in->dims.
//
// Route (new): Mat_Open -> Mat_VarReadNextInfo -> Mat_VarDuplicate(matvar, opt)
// and Mat_VarDuplicate(dup, opt). Neither Mat_VarDuplicate nor Mat_VarReadInfo
// appears in the accepted-harness call list, so this opens a distinct route
// into the region and drives the same bytes through the duplicate path before
// any read that might reproduce the known crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The MATLAB v7.3 (HDF5) container magic is a plain text header, so the
    // seed PoC stays a valid seed when passed through verbatim. We do not
    // re-encode: the whole (data, size) buffer becomes the on-disk file.
    if (size == 0)
        return 0;

    // Carve a duplicate option from the last byte so the fuzzer owns the
    // opt parameter range of Mat_VarDuplicate without clamping to a safe value.
    int opt = static_cast<int>(data[size - 1]);

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Read variable headers (info only) and drive each through the duplicate
    // path. Mat_VarReadNextInfo populates rank/dims/internal straight from the
    // parsed metadata — exactly the attacker-controlled fields Mat_VarDuplicate
    // trusts for its dims memcpy.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Primary site under test: duplicate the freshly-parsed header. This
        // runs the in->rank * sizeof dims allocation/memcpy with whatever rank
        // the parser accepted from the fuzz bytes.
        matvar_t *dup = Mat_VarDuplicate(matvar, opt);

        if (dup != nullptr) {
            // Re-entrant duplicate: exercise the same copy a second time on a
            // variable that already carries a parser-derived rank/dims, and
            // through the opt!=0 branch (which may copy data too).
            matvar_t *dup2 = Mat_VarDuplicate(dup, opt ? 0 : 1);
            if (dup2 != nullptr)
                Mat_VarFree(dup2);

            Mat_VarFree(dup);
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}