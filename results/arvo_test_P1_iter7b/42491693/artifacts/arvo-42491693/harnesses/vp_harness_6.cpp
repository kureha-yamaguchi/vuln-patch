#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: drive the PoC bytes through Mat_Open -> Mat_VarReadNextInfo ->
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 with a MAT 7.3 HDF5
// struct variable, exercising the MAT_C_STRUCT branch that trusts the
// fields[]/num_fields pairing read from the file.
//
// The reference harness maps (data,size) -> a temp file passed to
// Mat_Open. We keep that exact byte-to-API mapping so the recorded PoC
// remains a valid seed, but we drive the parsed state through the read
// path directly, avoiding the Mat_GetDir metadata/attribute walk and the
// generic MatioRead teardown that produced unrelated crashes
// (Mat_H5ReadFieldNames memcpy-overlap and Mat_VarFree SEGV).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a plausible MAT header to be identified.
    if (size < 128) {
        return 0;
    }

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Do NOT call Mat_GetDir / Mat_Rewind here: those walk variable
    // metadata/attributes (Mat_H5ReadFieldNames) which contains an
    // unrelated memcpy-overlap defect, and their teardown has an
    // unrelated Mat_VarFree SEGV. Go straight to the data-read path.

    // Walk variables via the info-reader; this populates matvar->internal,
    // class_type, dims, num_fields, data etc. from the file. Then force the
    // full data read which routes into Mat_VarRead73, exercising the
    // MAT_C_STRUCT fields[]/num_fields assumption and the recursive
    // reference-data dereference.
    unsigned guard = 0;
    matvar_t *matvar = nullptr;
    while (guard++ < 64 &&
           (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Drive the data read: ReadData -> Mat_VarRead73 (struct branch).
        Mat_VarReadDataAll(matfd, matvar);

        // Free only what we own (the info-returned variable).
        Mat_VarFree(matvar);
        matvar = nullptr;
    }

    Mat_Close(matfd);

    return 0;
}