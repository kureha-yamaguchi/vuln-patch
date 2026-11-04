#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness targets H3: drive the PoC bytes into Mat_VarRead73 (and the
// recursive Mat_H5ReadNextReferenceData it calls) through the real public read
// path, while avoiding the Mat_GetDir metadata/attribute pre-scan that triggers
// unrelated HDF5 attribute/vlen/type-conversion bugs.
//
// Byte-to-API mapping is kept identical to the reference harness for the main
// input: (data, size) -> temp file -> Mat_Open -> read loop. We simply skip the
// Mat_GetDir() eager info-scan and the Mat_VarGetSize() step, so the PoC still
// reaches Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 the same way, but we
// don't drive the attribute-parsing teardown stages that produced the
// unrelated crashes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Deliberately do NOT call Mat_GetDir(): that eager pre-scan walks variable
    // attribute/datatype info (Mat_H5ReadVarInfo / Mat_H5ReadFieldNames) and
    // trips bugs in a different subsystem than the data-read path we're probing.
    //
    // Instead, read next-info + data for each variable, which is exactly the
    // reference harness's data-read path that reaches Mat_VarRead73 and the
    // recursive Mat_H5ReadNextReferenceData child-pointer dereference.

    matvar_t *matvar = nullptr;
    int guard = 0;
    while (guard++ < 4096 &&
           (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Drive the H3 site: Mat_VarReadDataAll -> ReadData -> Mat_VarRead73.
        // For a MAT_C_STRUCT variable this iterates fields[]/num_fields trusting
        // counts from the file; for MAT_C_CELL it recurses into
        // Mat_H5ReadNextReferenceData indexing cells[i]->internal->id.
        Mat_VarReadDataAll(matfd, matvar);

        // Avoid Mat_VarGetSize(): it recursively walks fields/cells during
        // teardown-style accounting and has produced unrelated crashes on a
        // half-initialized variable; the data-read above is the target site.
        Mat_VarFree(matvar);
        matvar = nullptr;
    }

    Mat_Close(matfd);
    return 0;
}