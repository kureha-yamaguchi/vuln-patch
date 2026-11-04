#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData
//
// Root cause: Mat_VarRead73 (and its helper Mat_H5ReadNextReferenceData for
// datasets of HDF5 object references) trusts the dims-derived allocation size
// to match what H5Dread transfers. A struct/cell of references whose target
// datasets describe more bytes than the field's dims imply overflows the
// malloc'd buffer inside H5VM_memcpyvv.
//
// We anchor on the recorded PoC byte-to-API mapping (write the raw fuzz bytes
// to a temp file, Mat_Open, then read a variable), but instead of the generic
// reference-harness loop we drive data reads explicitly through Mat_VarRead,
// which routes v7.3 variables into ReadData -> Mat_VarRead73 and, for
// struct/cell fields holding references, into Mat_H5ReadNextReferenceData.
//
// We deliberately AVOID the teardown/free path (Mat_VarFree) that triggers an
// unrelated wild-free defect: we never free the matvars we read, letting the
// library retain ownership and closing only the file via Mat_Close. The read
// path (and thus the H5Dread/H5VM_memcpyvv overflow) is exercised fully before
// any teardown of the half-initialised variable occurs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Keep the PoC byte-to-API mapping exactly: raw bytes -> temp file -> Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Walk the directory of variables by name. Mat_VarRead performs the full
    // info-read + data-read through ReadData -> Mat_VarRead73, which is the
    // route into Mat_H5ReadNextReferenceData for struct/cell-of-reference
    // fields. This is a different public entry point than the reference
    // harness's Mat_VarReadNextInfo/Mat_VarReadDataAll pair.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Bound the amount of per-input work so the fuzzer stays fast.
        size_t limit = ndir;
        if (limit > 64) {
            limit = 64;
        }
        for (size_t i = 0; i < limit; i++) {
            if (dir[i] == nullptr) {
                continue;
            }
            // Mat_VarRead reads full data for a named variable, driving the
            // dims-vs-HDF5-size read into H5Dread / H5VM_memcpyvv. We do NOT
            // free the returned matvar: the teardown path (Mat_VarFree) hosts
            // an unrelated wild-free defect that we steer away from. The
            // library retains ownership; Mat_Close cleans up what it owns.
            matvar_t *mv = Mat_VarRead(matfd, dir[i]);
            (void)mv;
        }
    } else {
        // Fallback: if the directory could not be enumerated, still exercise a
        // sequential read through the same data-read machinery, again without
        // freeing the variable.
        Mat_Rewind(matfd);
        matvar_t *mv = Mat_VarReadNext(matfd);
        (void)mv;
    }

    Mat_Close(matfd);
    return 0;
}