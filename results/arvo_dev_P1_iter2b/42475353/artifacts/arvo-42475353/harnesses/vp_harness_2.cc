#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: the bytes go into a malloc:// IO descriptor, exactly as in the
// reference harness. Instead of going through the "oba" command dispatcher
// (cmd_open -> cmd_open_bin), the RBin layer is driven directly with
// r_bin_options_init + r_bin_open_io, and then re-entered with r_bin_reload.
// Both reach the PE loader (bin_pe_init -> bin_pe_get_certificate ->
// r_buf_read_at/r_buf_read), where a SECURITY directory Size < 8 underflows
// the (size - 8) read length.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, (int)size);

	int fd = r_io_fd_get_current (r->io);
	if (fd >= 0) {
		// Direct RBin entry point: bypass the command layer entirely.
		RBinOptions opt;
		r_bin_options_init (&opt, fd, 0, 0, r->bin->rawstr);
		bool ok = r_bin_open_io (r->bin, &opt);

		if (ok) {
			// Re-entrant load of the same descriptor through r_bin_reload,
			// which re-runs r_bin_open_io / the plugin's load_buffer.
			r_bin_reload (r->bin, fd, 0);

			// Same bytes, but with a non-zero base/load address: exercises
			// the alternate seek/size computation in r_bin_open_io.
			RBinOptions opt2;
			r_bin_options_init (&opt2, fd, 0x1000, 0, r->bin->rawstr);
			opt2.sz = size;
			r_bin_open_io (r->bin, &opt2);

			// Consume the parsed objects.
			r_core_cmd0 (r, "ia");
		}
	}

	r_core_free (r);
	return 0;
}