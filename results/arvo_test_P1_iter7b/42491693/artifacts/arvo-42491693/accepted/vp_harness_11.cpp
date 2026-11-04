#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H3: Mat_VarRead73 with class_type==MAT_C_STRUCT.
//
// Route: MatioRead(file) -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead73.
// We keep the reference harness's exact byte-to-API mapping: the raw fuzz
// bytes are written to a temporary file and passed to MatioRead() unchanged,
// so the recorded PoC remains a valid, immediately-crashing seed. The library
// identifies the dialect (MAT 7.3 / HDF5) from the bytes itself, and the
// struct / cell reference-read path is reached through the normal
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 chain that MatioRead already
// drives for every variable it walks.
//
// We do not consume/split/re-encode the input and we do not add early returns
// that the reference harness lacks, so the PoC bytes flow to the API exactly
// as before. The fuzzer's mutations of the PoC then explore sibling violations
// of the same unchecked child/internal-pointer assumption in Mat_VarRead73 /
// Mat_H5ReadNextReferenceData.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  return MatioRead(temp_file.filename());
}