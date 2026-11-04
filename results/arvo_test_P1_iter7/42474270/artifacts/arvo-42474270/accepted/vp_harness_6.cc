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

	// ---- NEW ROUTE: open the same bytes via r_io_open + r_bin_open_io directly,
	// driving r_bin_object_new -> r_bin_object_set_items through a path the
	// reference harness never takes (it uses the 'oba' command only). ----
	// Build a malloc:// uri containing the fuzz payload so the io layer serves it.
	char uri[160];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) size);
	RIODesc *desc = r_io_open (r->io, uri, R_PERM_RW, 0644);
	if (desc) {
		// write the fuzz bytes into the io-backed buffer (same mapping: raw bytes, no re-encode)
		r_io_write_at (r->io, 0, data, size);
		// use this fd, then drive r_bin_open_io with a fuzz-controlled size field.
		r_io_use_fd (r->io, desc->fd);

		// Carve the controlling field (opt->sz) from the fuzz bytes so the fuzzer
		// can make the declared/open size disagree with the backing buffer size,
		// exercising the trust-the-size assumption in r_bin_open_io/object_new.
		ut64 forced_sz = 0;
		if (size >= 4) {
			forced_sz = ((ut64) data[0]) | ((ut64) data[1] << 8) |
				((ut64) data[2] << 16) | ((ut64) data[3] << 24);
		}

		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, r->bin->rawstr);
		// Give libFuzzer the whole range for the size field (do not clamp to safe).
		opt.sz = forced_sz;
		r_bin_open_io (r->bin, &opt);

		// Second drive with sz=0 (lets r_bin_open_io fall back to fd_size) so both
		// the "trusted small size" and "full size" shapes reach object_set_items.
		RBinOptions opt2;
		r_bin_options_init (&opt2, desc->fd, 0, 0, r->bin->rawstr);
		opt2.sz = 0;
		r_bin_open_io (r->bin, &opt2);
	}

	// ---- ANCHOR: keep the reference harness byte-to-API mapping EXACTLY so the
	// recorded PoC still reproduces the known crash on the vulnerable build. ----
	r_core_cmdf (r, "o malloc://%d", (int) size);
	r_io_write_at (r->io, 0, data, size);
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}