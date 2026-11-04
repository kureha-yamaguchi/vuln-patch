#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: drive the fuzzer's bytes through the same byte-to-API mapping as the
// reference harness (raw bytes -> temp file -> MatioRead), so the recorded
// PoC remains a valid seed. MatioRead walks each variable's info and calls
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73, which is exactly the route
// into the MAT_C_STRUCT branch of Mat_VarRead73 (and from there into
// Mat_H5ReadNextReferenceData for reference/struct/cell children).
//
// The reference harness drives this generically; here we keep the identical
// mapping so the PoC bytes reach the same parsed state, and let libFuzzer's
// mutations vary the struct/cell container shape (num_fields vs dims,
// data array sizing) that controls the unchecked child-pointer dereference.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the exact byte-to-API mapping of the reference harness: the whole
    // input buffer becomes the MAT file, no prefix consumed, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    return MatioRead(temp_file.filename());
}