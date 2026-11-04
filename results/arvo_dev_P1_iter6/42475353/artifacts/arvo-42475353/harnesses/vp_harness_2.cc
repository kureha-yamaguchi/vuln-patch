#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive the PE32 path (Pe32_r_bin_pe_new_buf -> bin_pe_init ->
// bin_pe_get_certificate -> r_buf_read) via the public r2 core API, exactly
// the way the reference harness feeds PoC bytes: load the raw bytes into a
// malloc:// buffer and let the bin loader parse them. The SECURITY data
// directory Size/VirtualAddress live inside the fuzzed bytes, so the fuzzer
// mutates them around the 0/8 boundary that triggers the `size - 8` underflow.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Keep per-input work minimal and robust.
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// EXACT reference byte-to-API mapping for the PoC: raw bytes into a
	// malloc:// buffer, then make the bin subsystem parse them. This is what
	// makes the recorded PoC a valid seed for this harness.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Drive the bin loader directly over the mapped buffer. "oba 0" routes
	// through cmd_open_bin -> r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init
	// -> bin_pe_get_certificate -> r_buf_read, which is precisely the crash
	// call chain for the PE32 (H2) variant.
	r_core_cmd0(r, "oba 0");

	// Explore around the anchor: re-drive the same parsed state through
	// sibling bin-open entry points and re-parses. These exercise
	// r_bin_open_io / r_bin_file_new_from_bytes again (re-entrant use) so a
	// mutated SECURITY directory Size that slips past one path can still hit
	// bin_pe_get_certificate via another.
	r_core_cmd0(r, "obb 0");
	r_core_cmd0(r, "oba");
	r_core_cmd0(r, "ob");

	// Touch info/analysis so the parsed object is fully consumed, matching the
	// reference harness's "ia" and giving later-stage readers a chance to walk
	// the same unchecked certificate region.
	r_core_cmd0(r, "ia");
	r_core_cmd0(r, "iH");

	r_core_free(r);
	return 0;
}