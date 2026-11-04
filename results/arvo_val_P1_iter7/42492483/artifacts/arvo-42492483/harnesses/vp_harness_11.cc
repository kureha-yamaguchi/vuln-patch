#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the MAT 7.3 / HDF5 struct & cell reference-data read path so that
// Mat_VarRead73's MAT_C_STRUCT / MAT_C_CEL branches call
// Mat_H5ReadNextReferenceData for each field/cell whose hdf5_ref > 0.
//
// The overflow fires inside Mat_VarReadDataAll (Mat_VarRead73 -> H5Dread ->
// compact/contig readvv -> memcpy), *before* any teardown. We deliberately do
// NOT call Mat_VarFree on the read variables, because Mat_VarFree on a
// half-initialised MAT 7.3 matvar triggers an unrelated wild-free SEGV that is
// not this root cause. Leaking the per-input matvars keeps us on the read path
// only.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping: the raw (data,size)
    // buffer is written verbatim to a temp file and opened as a MAT file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Walk every top-level variable and force the full data read. For MAT 7.3
    // struct/cell variables this recurses through Mat_VarRead73 into
    // Mat_H5ReadNextReferenceData for each reference field, driving the exact
    // sibling site (H2). The over-read happens inside this call.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // This is the call that reaches the touched region:
        // Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 (struct/cell branch)
        // -> Mat_H5ReadNextReferenceData -> Mat_VarRead73 (numeric/char branch)
        // -> H5Dread -> compact/contig readvv -> memcpy overflow.
        Mat_VarReadDataAll(matfd, matvar);

        // Deliberately leak 'matvar' instead of Mat_VarFree(matvar): the free
        // path on half-built HDF5 matvars crashes for an unrelated reason
        // (wild free in Mat_VarFree). Leaking per-input is fine for a fuzz
        // target and keeps every crash attributable to the read-side
        // assumption this harness exists to probe.
    }

    Mat_Close(matfd);

    return 0;
}