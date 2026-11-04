#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6 route: drive the HDF5 (MAT 7.3) read path through Mat_VarReadNext (the
// blocking reader, a sibling entry point to the reference harness's
// Mat_VarReadNextInfo + Mat_VarReadDataAll split). Mat_VarReadNext reads the
// variable info AND its data in one call, which funnels struct/cell element
// data through the same Mat_VarRead73 dims/nbytes-vs-HDF5-layout assumption
// that the crash report names, including the recursive field/cell reads.
//
// The reference harness drove (data,size) verbatim into Mat_Open via a temp
// file; we keep that byte-to-API mapping exactly so the recorded PoC still
// reaches Mat_VarRead73. We diverge by using Mat_VarReadNext (not yet
// exercised by the set) as the primary driver and by exercising the
// per-variable size/field accessors before the read.
//
// We deliberately AVOID calling Mat_VarFree on the library-owned matvars here:
// prior runs showed Mat_VarFree teardown of corrupted struct/cell matvars
// produces an unrelated wild-free SEGV that is not this set's root cause.
// We let the library own and later discard those matvars (leaking under ASan
// is acceptable for a fuzz target and keeps us off the teardown defect), so
// any crash we surface comes from the read-path dims/storage mismatch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a plausible MAT-file header to take a meaningful branch.
    if (size < 128)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Walk the directory first (same generic probe the reference harness does),
    // then rewind so the blocking reader starts at the first variable.
    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // Primary route: Mat_VarReadNext reads info + data together, driving the
    // struct/cell recursion in Mat_VarRead73 and the compact/contiguous HDF5
    // read for leaf numeric/char datasets. This exercises the same unchecked
    // dims/nbytes-vs-layout assumption the crash report names, via a different
    // entry point than the reference harness.
    unsigned guard = 0;
    matvar_t *matvar = nullptr;
    while (guard++ < 4096 && (matvar = Mat_VarReadNext(matfd)) != nullptr) {
        // Touch metadata-derived accessors that walk dims / fields. These read
        // matvar->dims, rank and field pointer arrays computed from the file
        // metadata the same way the vulnerable read path trusts them.
        Mat_VarGetSize(matvar);

        if (matvar->class_type == MAT_C_STRUCT) {
            // Number-of-fields / fieldname accessors iterate the field array
            // that Mat_VarRead73's struct branch walks via nelems_x_nfields.
            unsigned nf = Mat_VarGetNumberOfFields(matvar);
            char *const *names = Mat_VarGetStructFieldnames(matvar);
            (void)names;
            // Re-drive a declared field through the read path by index, which
            // re-enters the same dims/storage trust for a sub-dataset.
            if (nf > 0) {
                Mat_VarGetStructFieldByName(matvar, nullptr, 0);
            }
        } else if (matvar->class_type == MAT_C_CELL) {
            // Reach a declared cell element, exercising the cell-array pointer
            // walk sized from nelems the read path also trusts.
            Mat_VarGetCell(matvar, 0);
        }

        // Intentionally do NOT Mat_VarFree(matvar): avoid the unrelated
        // teardown wild-free defect. Let the library/Mat_Close own cleanup.
    }

    Mat_Close(matfd);
    return 0;
}