#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: drive (data,size) into Mat_VarReadDataAll -> ReadData -> Mat_VarRead73
// for MAT 7.3 HDF5 struct variables, reaching the unchecked child-pointer
// assumption in the MAT_C_STRUCT branch / Mat_H5ReadNextReferenceData.
//
// Keep the reference harness's byte-to-API mapping exactly (raw bytes -> temp
// file -> Mat_Open), but DIVERGE from MatioRead: skip Mat_GetDir (the metadata
// / attribute info-scan stage that produces unrelated HDF5 attribute-parsing
// crashes and the Mat_VarFree teardown SEGV), and instead go straight to the
// data-read loop that lands in the assigned region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    // Same byte-to-API mapping as the reference harness: raw bytes to a file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // NOTE: deliberately NOT calling Mat_GetDir here. Mat_GetDir drives the
    // attribute/metadata info-scan stage (Mat_H5ReadVarInfo / Mat_H5ReadFieldNames)
    // which contains distinct HDF5 attribute-parsing defects unrelated to the
    // root cause under analysis. We drive only the variable data-read path,
    // which reaches Mat_VarReadDataAll -> ReadData -> Mat_VarRead73.
    Mat_Rewind(matfd);

    // Walk variables and force the data-read path (the assigned region).
    // Mat_VarReadNextInfo returns the per-variable matvar with class_type,
    // dims, internal->num_fields and data populated from the file; passing it
    // to Mat_VarReadDataAll executes the MAT_C_STRUCT branch of Mat_VarRead73
    // and the recursive Mat_H5ReadNextReferenceData child-pointer dereference.
    matvar_t* matvar = nullptr;
    unsigned guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarFree(matvar);
        if (++guard > 4096)
            break;
    }

    Mat_Close(matfd);
    return 0;
}