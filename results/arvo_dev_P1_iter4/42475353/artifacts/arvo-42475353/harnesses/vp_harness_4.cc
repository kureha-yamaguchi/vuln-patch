#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: reproduce the reference harness byte-to-API mapping exactly.
	// The recorded PoC crashes here (bin_pe_get_certificate via oba 0).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// This is the anchored call the PoC was shaped for: it drives
	// cmd_open_bin -> r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> ... -> bin_pe_get_certificate -> r_buf_read.
	r_core_cmd0(r, "oba 0");

	// --- EXPLORE (H3): drive the SAME bytes through r_bin_open directly with
	// a fuzz-controlled offset/sz so that the load_bytes branch in
	// r_bin_object_new computes bytes_sz - offset with offset > bytes_sz,
	// underflowing the read length passed to r_buf_read_at.
	//
	// r_bin_open is an uncovered public entry point (libr/bin/bin.c:207) that
	// no accepted harness calls. It routes into r_bin_open_io with an opt we
	// fully control, which feeds untrusted offset/sz into r_bin_object_new.
	{
		// Carve the controlling fields from the head of the fuzz input.
		// Give libFuzzer the whole 64-bit range for offset and sz; do NOT
		// clamp to "safe" values.
		ut64 offset = 0;
		ut64 bsz = 0;
		if (size >= 16) {
			memcpy(&offset, data, 8);
			memcpy(&bsz, data + 8, 8);
		} else if (size >= 8) {
			memcpy(&offset, data, 8);
		}

		// Find a currently-open fd (the malloc:// we just opened) to re-bind
		// the bin to, so r_bin_open_io reads from the buffer that holds our
		// bytes. This keeps the fuzzed bytes flowing into the PE parser.
		int fd = r_io_fd_get_current(r->io);
		if (fd >= 0) {
			RIODesc *desc = r_io_desc_get(r->io, fd);
			if (desc) {
				RBinOptions opt;
				// Initialise the common fields through the public initialiser,
				// then override the ones we want the fuzzer to own.
				r_bin_options_init(&opt, desc->fd, offset /*baseaddr*/, offset /*loadaddr*/, r->bin->rawstr);
				opt.offset = offset;   // untrusted: can exceed buffer size
				opt.sz = bsz;          // untrusted read/alloc length
				opt.baseaddr = offset;
				opt.loadaddr = offset;
				// r_bin_open resolves the uri to the existing fd and calls
				// r_bin_open_io(bin, &opt), reaching r_bin_object_new with our
				// offset/sz -> load_bytes path -> r_buf_read_at underflow.
				const char *name = r_io_desc_get(r->io, fd) ? r->bin->file : NULL;
				(void)name;
				r_bin_open(r->bin, "malloc://0", &opt);
			}
		}
	}

	r_core_free(r);
	return 0;
}