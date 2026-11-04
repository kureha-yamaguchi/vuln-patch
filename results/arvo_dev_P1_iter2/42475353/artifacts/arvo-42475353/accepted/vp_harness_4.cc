#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: instead of going through the "oba" command (cmd_open -> cmd_open_bin),
// drive the RBin loader directly through the public r_bin_options_init +
// r_bin_open_io entry points on the same malloc:// backed IO descriptor that the
// reference harness builds. The PoC bytes are written verbatim, so the recorded
// seed reaches PE parsing (bin_pe_init -> bin_pe_get_certificate -> r_buf_read_at)
// along this new path.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	if (Size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)Size);
	r_io_write_at (r->io, 0, Data, Size);

	int fd = r_io_fd_get_current (r->io);
	RIODesc *desc = r_io_desc_get (r->io, fd);
	if (desc && r->bin) {
		// Direct public API load: no command parsing involved.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, r->bin->rawstr);
		bool ok = r_bin_open_io (r->bin, &opt);

		if (ok) {
			// Exercise the loaded object through listing modes.
			r_core_bin_list (r, 'j');
			r_core_bin_list (r, 'q');
			r_core_cmd0 (r, "ia");
		}

		// Re-entrant load of the same descriptor with a different base
		// address taken from the input, creating a second RBinFile/object
		// over identical bytes (re-runs PE init incl. certificate parsing).
		ut64 baddr = 0;
		if (Size >= 4) {
			baddr = ((ut64)Data[Size - 1] << 12) | ((ut64)Data[Size - 2] << 20);
		}
		RBinOptions opt2;
		r_bin_options_init (&opt2, desc->fd, baddr, 0, r->bin->rawstr);
		if (r_bin_open_io (r->bin, &opt2)) {
			r_core_bin_list (r, '*');
			r_core_cmd0 (r, "iS");
		}
	}

	r_core_free (r);
	return 0;
}