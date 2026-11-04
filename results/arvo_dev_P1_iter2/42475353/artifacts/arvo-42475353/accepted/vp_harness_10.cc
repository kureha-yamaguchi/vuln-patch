#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: feed the same bytes (written into a malloc:// IO descriptor, exactly
// like the reference harness) into the bin loader through r_bin_open() rather
// than through the "oba" command. r_bin_open reuses the existing fd and goes
// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
// PE load_buffer -> bin_pe_init -> bin_pe_get_certificate -> r_buf_read_at.
// After that, the parsed state is driven through r_cmd_call (the command
// dispatcher directly, bypassing r_core_cmd), then the anchor "oba 0" re-loads
// the same bytes a second time to exercise re-entrant loading.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	if (!Data || Size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	r_core_cmdf (r, "o malloc://%d", (int)Size);
	r_io_write_at (r->io, 0, Data, Size);

	int fd = r_io_fd_get_current (r->io);
	if (fd >= 0) {
		char uri[64];
		snprintf (uri, sizeof (uri), "malloc://%d", (int)Size);
		RBinOptions opt;
		r_bin_options_init (&opt, fd, 0, 0, r->bin->rawstr);
		// New route into the loader: r_bin_open with an already-open fd.
		(void)r_bin_open (r->bin, uri, &opt);

		// Drive the parsed state through the raw command dispatcher.
		if (r->rcmd) {
			(void)r_cmd_call (r->rcmd, "ia");
			(void)r_cmd_call (r->rcmd, "ob");
		}
	}

	// Anchor path: reload the same bytes through the "oba" command, which
	// re-enters r_bin_open_io with a binfile already present.
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}