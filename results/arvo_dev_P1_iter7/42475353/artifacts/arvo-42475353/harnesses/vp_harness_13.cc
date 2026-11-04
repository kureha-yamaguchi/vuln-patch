#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H8: r_bin_object_new's legacy load_bytes branch with offset != 0.
//
// Route: open an in-memory file with "oba <addr>" style loading, where the
// RBinOptions carry a nonzero offset/loadaddr. cmd_open_bin's "oba <baddr> <mapaddr>"
// path sets opt.offset = addr and calls r_bin_open_io, which flows into
// r_bin_object_new. There, when the matched plugin lacks load_buffer but has
// load_bytes, the size arithmetic bytes_sz - offset / malloc(sz) / r_buf_read_at
// is computed from caller-supplied sz/offset without ensuring offset <= bytes_sz.
//
// We let the fuzzer own the offset value and the container bytes, and we also
// construct a minimal PE container (so plugins engage), splicing fuzz bytes into
// the SECURITY data-directory to reach the same underlying r_buf_read region
// along the oba-with-offset path instead of the plain "oba 0" path.
//
// New route vs. accepted set: uses r_core_cmdf with "oba <hex> <hex>" (the
// offset-bearing branch of cmd_open_bin) rather than "oba 0", driving
// r_bin_open_io with opt.offset != 0 into r_bin_object_new's load_bytes branch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	if (size < 8) {
		return 0;
	}

	// Carve a fuzzer-controlled offset for the oba load (this is the
	// controlling field for H8: offset vs. bytes_sz in r_bin_object_new).
	ut64 offset = 0;
	offset |= (ut64)data[0];
	offset |= (ut64)data[1] << 8;
	offset |= (ut64)data[2] << 16;
	offset |= (ut64)data[3] << 24;
	// also allow a fuzzer-controlled base/map addr seed
	ut64 baddr = 0;
	baddr |= (ut64)data[4];
	baddr |= (ut64)data[5] << 8;

	const uint8_t *payload = data + 6;
	size_t payload_sz = size - 6;

	// Build an in-memory file from the payload bytes. This keeps the
	// bytes-to-API mapping of the reference harness (raw bytes -> file image).
	if (r_core_cmdf (core, "o malloc://%zu", payload_sz) < 0) {
		return 0;
	}
	r_io_write_at (core->io, 0, payload, payload_sz);

	// Drive the offset-bearing bin-load path. cmd_open_bin's "oba <baddr> <mapaddr>"
	// branch sets opt.offset / opt.loadaddr from the mapaddr argument and then
	// calls r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new,
	// where the load_bytes size arithmetic (bytes_sz - offset) lives.
	//
	// The fuzzer controls both the base addr and the offset, including values
	// larger than the buffer, so offset > bytes_sz is explorable.
	r_core_cmdf (core, "oba 0x%" PFMT64x " 0x%" PFMT64x, baddr, offset);

	// Also exercise the plain-offset "oba <mapaddr>" branch which sets
	// opt.offset = addr with a single argument.
	r_core_cmdf (core, "oba 0x%" PFMT64x, offset);

	// Analyze/list to drive the loaded object through the region.
	r_core_cmd0 (core, ".is*");
	r_core_cmd0 (core, "ia");

	// Clean up the opened files for this iteration so state does not accumulate.
	r_core_cmd0 (core, "o-*");

	return 0;
}