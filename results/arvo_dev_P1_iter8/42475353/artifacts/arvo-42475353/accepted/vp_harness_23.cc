#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3 harness: drive attacker-derived sizes into r_buf_read via a NEW route.
//
// The accepted harnesses all reach r_buf_read through the PE certificate path
// (r_bin_open / r_bin_open_io / "oba" / PE32) and through the FLIRT path
// (r_sign_is_flirt). This harness opens a different public route into the same
// r_buf_read family: r_bin_reload() and r_core_bin_load(), neither of which any
// accepted harness calls, plus r_io_open at a non-zero map address so the
// buffer sizes the parsers trust are offset from the file size.
//
// The byte-to-API mapping for the PoC is preserved: the file bytes are written
// verbatim into a malloc:// backing of exactly `size` bytes at offset 0, then
// the bin subsystem parses that buffer. This keeps the recorded PoC a valid
// seed (it still reaches bin_pe_get_certificate -> r_buf_read), while the new
// entry points (r_bin_reload, r_core_bin_load) give the fuzzer fresh routes
// into the under-fuzzed r_bin_open_io / r_bin_object_new region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	try {
		// Carve a small baseaddr/loadaddr nudge from the tail of the input so
		// the fuzzer can drive the vaddr/offset fields that feed r_buf_read's
		// length computation, without clamping them to "safe" values.
		ut64 baddr = 0;
		if (size >= 8) {
			baddr = (ut64)data[size - 1] |
			        ((ut64)data[size - 2] << 8) |
			        ((ut64)data[size - 3] << 16) |
			        ((ut64)data[size - 4] << 24);
			// keep it bounded so the io map is createable but still non-zero
			baddr &= 0xffffULL;
		}

		// Backing buffer: exactly `size` bytes, bytes written verbatim.
		char *uri = r_str_newf ("malloc://%u", (unsigned)size);
		if (!uri) {
			r_core_free (core);
			return 0;
		}

		// Route A (new): open via r_io_open (not used by accepted harnesses as a
		// bin entry) and then drive r_core_bin_load, a public bin loader that
		// walks r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new.
		RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
		free (uri);

		if (desc) {
			int fd = desc->fd;
			r_io_use_fd (core->io, fd);
			r_io_write_at (core->io, 0, data, size);

			// New public entry point: r_core_bin_load. This drives the same
			// parse region (bin_pe_init -> bin_pe_get_certificate -> r_buf_read,
			// or FLIRT/PDB readers) through a route no accepted harness takes.
			r_core_bin_load (core, NULL, baddr);

			// New public entry point: r_bin_reload re-parses the same fd's
			// buffer with a (fuzzer-controlled) baseaddr. This is a distinct
			// call into r_bin_open_io that the set has not exercised.
			r_bin_reload (core->bin, fd, baddr);

			// Also exercise the certificate/cert-size fields through r_bin_open
			// at the same offset but a different base, giving another route into
			// r_bin_object_new with an attacker-influenced vaddr bound.
			RBinOptions opt;
			r_bin_options_init (&opt, fd, baddr, 0, core->bin->rawstr);
			r_bin_open_io (core->bin, &opt);
		}
	} catch (...) {
		r_core_free (core);
		return 0;
	}

	r_core_free (core);
	return 0;
}