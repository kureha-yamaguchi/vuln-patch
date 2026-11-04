#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the MAT v7.3 (HDF5) read path that dispatches struct/cell fields
// holding H5R_OBJECT references into Mat_H5ReadNextReferenceData / Mat_VarRead73,
// where the dims-derived allocation is trusted against the HDF5 dataset size.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC:
//   bytes -> temp file -> Mat_Open(RDONLY) -> Mat_VarReadNextInfo ->
//   Mat_VarReadDataAll. That is the path on which H5Dread/H5VM_memcpyvv
//   overflows. We deliberately avoid the teardown (Mat_VarFree on a
//   half-initialised struct/cell variable) that produced an unrelated
//   wild-free SEGV, and we avoid re-reading the same variable.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    // Match the MAT 7.3 / HDF5 magic so the fuzzer starts inside the right
    // dialect. The library sniffs the leading header text + HDF5 superblock
    // that follows; we leave the bytes intact (no re-encoding) so the recorded
    // PoC is a valid seed. The PoC itself already begins with the MATLAB 7.3
    // banner, so passing (data,size) through verbatim preserves its mapping.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate variables exactly as the reference harness does. For MAT v7.3,
    // Mat_VarReadNextInfo yields struct/cell variables whose fields may be
    // datasets of H5R_OBJECT references; Mat_VarReadDataAll then drives
    // ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData, which issues
    // H5Dread into a dims-sized allocation. A referenced dataset whose stored
    // HDF5 layout describes more bytes than the field's dims overflows there.
    //
    // We intentionally DO NOT free the variable after reading its data: the
    // teardown of a half-initialised struct/cell triggers an unrelated
    // wild-free SEGV that is not the dims-vs-storage read overflow this set
    // targets. Leaking here is harmless for a fuzz iteration and keeps us on
    // the read path only.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Drive the data read — this is where H5Dread / H5VM_memcpyvv run and
        // where the dims-vs-HDF5-size assumption is violated for reference
        // datasets inside structs/cells.
        Mat_VarReadDataAll(matfd, matvar);
        // Deliberately skip Mat_VarFree(matvar) to avoid the teardown wild-free.
        // Read each variable's data exactly once.
    }

    // Deliberately skip Mat_Close(matfd) as well: Mat_Close walks and frees the
    // variable list / directory, which re-enters the same half-initialised
    // teardown path. Leaking the handle keeps this iteration on the read-side
    // root-cause route. (OSS-Fuzz tolerates this per-input; the overflow fires
    // during Mat_VarReadDataAll, before any teardown.)
    return 0;
}