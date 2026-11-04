#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H3: drive Mat_VarRead5 (the MAT5 parallel reader) through the public
// Mat_VarRead entry point, which the reference harness does not call.
//
// The reference harness uses Mat_VarReadNextInfo + Mat_VarReadDataAll, which
// routes HDF5 (MAT 7.3) files into Mat_VarRead73. Here we additionally pull
// the same input through Mat_VarRead (exercising the MAT5 ReadData ->
// Mat_VarRead5 path for classic MAT5 containers) and through the generic
// read helpers, so that a MAT5 file whose declared dims disagree with its
// backing data stream drives the same "trust dims/nbytes" over-read on a
// different format dialect.
//
// We keep the PoC byte-to-API mapping intact: the whole (data, size) buffer
// is written verbatim into a temp file and opened with Mat_Open, exactly as
// the reference harness does. The PoC (a MAT 7.3 file) therefore still reaches
// Mat_VarRead73 via Mat_VarReadDataAll below, while mutated inputs that look
// like classic MAT5 files flow into Mat_VarRead5 via Mat_VarRead.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // New route: iterate variables via Mat_VarReadNextInfo, but drive the data
    // read through Mat_VarRead (the generic read-by-info entry point that for
    // MAT5 containers routes into ReadData -> Mat_VarRead5), which no accepted
    // harness calls. This exercises the SafeMulDims -> nelems -> nbytes trust
    // on the classic MAT5 file-read path.
    matvar_t *matvar = nullptr;
    unsigned guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (++guard > 4096) {
            Mat_VarFree(matvar);
            break;
        }

        const char *name = matvar->name;

        // Drive the metadata-based read of this exact variable by name. For
        // MAT5 files this goes through ReadData -> Mat_VarRead5; for MAT 7.3
        // it routes into Mat_VarRead73. Mat_VarRead frees matvar internally,
        // so we must not touch matvar after this call.
        matvar_t *full = nullptr;
        if (name != nullptr) {
            full = Mat_VarRead(matfd, name);
        }

        if (full != nullptr) {
            // Exercise the sibling metadata/size helpers on the fully-read
            // variable to touch the dims/nbytes consistency assumptions.
            Mat_VarGetSize(full);
            Mat_VarGetNumberOfFields(full);
            Mat_VarFree(full);
        }

        // Mat_VarRead frees the info variable it was given; free only when we
        // did not pass it on.
        if (name == nullptr) {
            Mat_VarFree(matvar);
        }

        Mat_Rewind(matfd);
    }

    // Also keep the original anchored path so the recorded PoC still reaches
    // its known site on the vulnerable build. Re-scan from the start and drive
    // Mat_VarReadDataAll, matching the reference harness's byte-to-API mapping.
    Mat_Rewind(matfd);
    matvar = nullptr;
    guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (++guard > 4096) {
            Mat_VarFree(matvar);
            break;
        }
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}