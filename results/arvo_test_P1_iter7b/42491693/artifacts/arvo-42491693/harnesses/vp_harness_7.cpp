#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: Mat_VarRead73 with a MAT 7.3 HDF5 struct variable.
//
// We keep the reference harness's byte-to-API mapping EXACTLY: the fuzz bytes
// are written verbatim to a temp file and handed to MatioRead(), which opens
// the MAT file and drives Mat_VarReadNextInfo -> Mat_VarReadDataAll -> ReadData
// -> Mat_VarRead73 (the assigned crash frame) for every variable it finds.
//
// This mapping makes the recorded PoC a valid seed. The fuzzer's mutations of
// the PoC then vary num_fields / dims / the fields[] array populated from the
// HDF5 group, which is exactly the controlling state for the H3 assumption
// (Mat_VarRead73's MAT_C_STRUCT case trusts the count/data pairing from the
// file before dereferencing each fields[i]).
//
// We do not re-encode, split, or consume any prefix of the input, so the PoC
// reaches the API identically to the reference harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Small lower bound: a MAT 7.3 file needs at least a header. Guard trivial
  // inputs so we don't spin the library on nonsense, but never consume or
  // reshape the PoC bytes.
  if (size < 128)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  // Identical byte-to-API mapping as the reference harness: pass the file to
  // the project's real public read path, which walks into Mat_VarRead73.
  return MatioRead(temp_file.filename());
}