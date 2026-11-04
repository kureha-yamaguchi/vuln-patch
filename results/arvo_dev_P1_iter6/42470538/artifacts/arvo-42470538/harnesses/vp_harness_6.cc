#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H5: drive the mdmp bytes through r_bin_load_io (which calls r_bin_load_io2
// twice: once with MAX_LOAD_SIZE=0, once with UT64_MAX) directly on an open fd.
// This is the "truncated-then-full" load path: the plugin's internal stream
// offsets are the only guard, and mdmp lacks bounds checks, so r_bin_load_io2
// hands a possibly-short buffer to r_bin_file_new_from_bytes -> r_bin_object_new
// -> r_bin_object_set_items -> sections() -> r_str_utf16_to_utf8.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC
// (malloc:// of the full size, raw write at 0, no prefix/re-encoding) so the
// recorded PoC remains a valid seed, but we reach the region through
// r_bin_load_io directly instead of the "oba 0" command, opening a new route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: a malloc:// backing of exactly
	// `size` bytes, then write the raw fuzz bytes at offset 0. No length
	// prefix, no re-encoding; the PoC bytes land verbatim in the buffer that
	// r_bin_mdmp_new_buf will copy via r_buf_set_bytes.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Grab the currently open fd (the malloc:// descriptor we just created).
	int fd = r_io_fd_get_current (r->io);
	if (fd >= 0) {
		// NEW ROUTE: call r_bin_load_io directly on the open fd. This is a
		// distinct public API entry (not "oba 0"/"ia") into r_bin_load_io2.
		// r_bin_load_io issues r_bin_load_io2 with MAX_LOAD_SIZE=0 first,
		// which inside io2 becomes sz = file_sz (then R_MIN(file_sz, sz)),
		// then retries with UT64_MAX on failure. The mdmp plugin parses
		// stream directory offsets/counts from the buffer; if any module/misc
		// stream string RVA+length points past the (possibly truncated)
		// buffer, sections() walks r_str_utf16_to_utf8 off the allocation.
		//
		// Carry the whole file: we deliberately do NOT clamp any field, so
		// libFuzzer's mutations of the MDMP header/stream offsets exercise
		// the unvalidated length assumption at this site.

		// Vary the base address / load address from a few carved bytes so the
		// fuzzer can drive the seekaddr used by fd_read_at in io2, probing the
		// truncated-read path with different alignments.
		ut64 baddr = 0;
		if (size >= 8) {
			// Use a couple of payload bytes (not the MDMP magic) to perturb
			// the base address passed down into io2's read-at seek.
			baddr = (ut64)data[4] | ((ut64)data[5] << 8);
		}

		// First pass: the direct r_bin_load_io route (io2 twice).
		r_bin_load_io (r->bin, fd, baddr, 0, 0, 0, NULL);

		// Second pass: r_bin_reload on the same fd. This is another indexed
		// caller of r_bin_load_io (bin.c) and re-enters the same mdmp parsing
		// path, exercising re-entrant use of the possibly-short buffer.
		r_bin_reload (r->bin, fd, baddr);
	}

	r_core_free (r);
	return 0;
}