#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the raw
    // fuzz bytes become a MAT file on disk and are opened read-only. This is
    // what makes the recorded MAT 7.3 / HDF5 PoC a valid seed and lets the
    // fuzzer mutate the embedded HDF5 container's dataspace / layout / dims.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr) {
        return 0;
    }

    // Drive the same metadata + data-read path the reference harness drives.
    // Mat_VarReadDataAll -> ReadData -> Mat_VarRead73; for a MAT_C_STRUCT /
    // MAT_C_CELL whose fields are datasets of H5R_OBJECT references this
    // dispatches into Mat_H5ReadNextReferenceData (H2), which sizes the
    // field matvar's allocation from its dims and then issues H5Dread --
    // if the referenced HDF5 dataset's stored layout/dataspace describes
    // more bytes than the dims imply, H5VM_memcpyvv reads past the buffer.
    //
    // Deliberately do NOT call Mat_VarFree here: the teardown path contains
    // a separate, unrelated wild-free defect that is not the dims-vs-HDF5
    // read overflow this harness targets. Leaking the matvars keeps the
    // harness strictly on the Mat_VarRead73 -> H5Dread read path.
    try {
        size_t n = 0;
        Mat_GetDir(matfd, &n);
        Mat_Rewind(matfd);

        matvar_t* matvar = nullptr;
        unsigned int guard = 0;
        while (guard++ < 4096 &&
               (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            // Trigger the data read (struct/cell of references -> H2 site).
            Mat_VarReadDataAll(matfd, matvar);
            Mat_VarGetSize(matvar);
            // Intentionally not freeing matvar to avoid the teardown bug.
        }
    } catch (...) {
        // Library signalled an error we don't own; close and bail.
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }

    return 0;
}