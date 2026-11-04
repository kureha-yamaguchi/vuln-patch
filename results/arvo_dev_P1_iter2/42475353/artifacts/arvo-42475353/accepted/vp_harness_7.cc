#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: instead of the "oba 0" command path (cmd_open -> cmd_open_bin ->
// r_bin_open_io), load the in-memory PE through the public r_core_bin_load()
// entry point. With a NULL uri and an io plugin backed desc (malloc://), this
// goes r_core_bin_load -> r_core_file_do_load_for_io_plugin -> r_bin_open_io
// -> r_bin_file_new_from_bytes -> r_bin_object_new -> PE load_buffer ->
// bin_pe_init -> bin_pe_get_certificate -> r_buf_read_at/r_buf_read.
// The certificate code assumes Size >= 8 (size - 8 passed as a length) and
// that vaddr + size does not wrap; any input violating that from this entry
// point is a sibling of the known crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, (int)size);

	// New route into the bin loader: core-level bin load of the current
	// io desc (no file uri), which uses the io-plugin load path.
	r_core_bin_load (r, NULL, 0);

	// Drive the parsed state through info queries.
	char *s = r_core_cmd_str (r, "iI");
	free (s);
	r_core_cmd0 (r, "ia");

	// Re-entrant load of the same bytes via the command path, now with an
	// existing binfile present (different branch in r_bin_open_io).
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "iS");

	r_core_free (r);
	return 0;
}