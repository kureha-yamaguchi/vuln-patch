#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: Mat_VarRead73 with class_type == MAT_C_STRUCT.
//
// Route: MatioRead(file) -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead73.
// We keep the reference harness's exact byte-to-API mapping: the fuzz bytes
// are written verbatim to a temp file and handed to MatioRead(), so the
// recorded PoC still drives the library the same way and remains a valid seed.
//
// The reference harness's MatioRead already walks Mat_VarReadNextInfo ->
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73, which is precisely the
// path into the struct branch we want to exercise. The fuzzer owns the HDF5
// bytes that construct a struct variable whose num_fields / dims over-count
// the fields[] array, so the unchecked child-pointer assumption in the
// MAT_C_STRUCT case of Mat_VarRead73 is reached with the whole input range.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep per-input work small and bounded.
    if (size < 16)
        return 0;

    // Preserve the reference harness's byte-to-API mapping exactly:
    // write the raw fuzz bytes to a temp file and feed MatioRead().
    FuzzerTemporaryFile temp_file(data, size);

    // This drives Mat_Open -> Mat_VarReadNextInfo -> Mat_VarReadDataAll ->
    // ReadData -> Mat_VarRead73 (the H3 site) for each variable in the file.
    MatioRead(temp_file.filename());

    return 0;
}