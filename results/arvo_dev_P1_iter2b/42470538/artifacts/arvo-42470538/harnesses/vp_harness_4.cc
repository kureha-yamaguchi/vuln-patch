#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes -> API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)Size);
	r_io_write_at (r->io, 0, Data, (int)Size);

	int fd = r_io_fd_get_current (r->io);
	if (fd >= 0) {
		// New route: public RBin entry point r_bin_load ->
		// r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes ->
		// r_bin_object_new -> r_bin_object_set_items -> plugin sections().
		int ok = r_bin_load (r->bin, NULL, 0, 0, 0, fd, false);

		if (ok) {
			// Drive the parsed object through further consumers
			// (sections, version info -> bin_pe_versioninfo, strings).
			char *s = r_core_cmd_str_pipe (r, "iS");
			free (s);
			s = r_core_cmd_str_pipe (r, "iV");
			free (s);
			s = r_core_cmd_str_pipe (r, "iz");
			free (s);
		}

		// Reload the same fd at a different base address: re-runs the
		// plugin's load + set_items on the same bytes.
		r_bin_load (r->bin, NULL, 0x1000, 0, 0, fd, true);
	}

	// Anchored route from the reference harness.
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}