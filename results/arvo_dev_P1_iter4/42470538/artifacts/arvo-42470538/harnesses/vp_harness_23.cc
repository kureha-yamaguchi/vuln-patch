#include <stdio.h>
#include <r_core.h>

// H6: drive MDMP bytes through the alternate entry point
// r_bin_file_new_from_fd (-> r_bin_object_new -> set_items -> sections)
// in addition to the anchored reference mapping (oba 0 / ia).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- EXPLORATION ROUTE: alternate entry point r_bin_file_new_from_fd ----
	// Open a second in-memory fd with the same bytes and drive it through the
	// RBin public API by fd, exercising r_bin_object_new/set_items/sections
	// along a path the reference harness never takes.
	{
		RIODesc *desc = r_io_open_nomap (r->io, "malloc://1024", R_IO_READ | R_IO_WRITE, 0644);
		if (desc) {
			r_io_use_fd (r->io, desc->fd);
			r_io_write_at (r->io, 0, data, size);

			RBinFileOptions opt;
			memset (&opt, 0, sizeof (opt));
			// RBinFileOptions members vary; initialise via the public helper so
			// we don't depend on field names that may not exist.
			r_bin_file_options_init (&opt, desc->fd, UT64_MAX, 0, r->bin->rawstr);

			RBinFile *bf = r_bin_file_new_from_fd (r->bin, desc->fd, &opt);
			(void) bf; // library owns it; don't free
		}
	}

	// ---- ANCHOR: reference harness byte-to-API mapping, verbatim ----
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}