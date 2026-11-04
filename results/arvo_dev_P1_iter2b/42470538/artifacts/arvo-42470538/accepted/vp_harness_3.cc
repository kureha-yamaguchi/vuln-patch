#include <stdio.h>
#include <r_core.h>

// Sibling-route harness for the r_str_utf16_to_utf8 OOB reached via
// the mdmp/art bin plugins' sections() path.
//
// The reference harness drives the parse via "oba 0" + "ia".
// Here we open a NEW ROUTE into the same region through the public
// bin API r_bin_load_as() and r_bin_reload(), plus r_core_bin_rebase()
// (which itself calls r_bin_object_set_items -> sections -> the OOB),
// instead of the cmd_open_bin / r_bin_load_io path. The input bytes are
// mapped identically (malloc:// + write) so the recorded PoC remains a
// valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness:
	// back the file with an in-memory malloc:// of exactly size bytes.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	int fd = r_io_fd_get_current (core->io);
	if (fd >= 0) {
		RBin *bin = core->bin;

		// NEW ROUTE 1: r_bin_load_as() -> r_bin_load_io ->
		// r_bin_load_io2 -> r_bin_file_new_from_bytes ->
		// r_bin_object_new -> r_bin_object_set_items -> sections.
		// This reaches the crash region via the public bin loader
		// directly, not via cmd_open_bin.
		ut64 baddr = r_config_get_i (core->config, "bin.baddr");
		r_bin_load_as (bin, NULL, baddr, 0, 0, fd, bin->rawstr, 0, NULL);

		// NEW ROUTE 2: r_bin_reload() re-drives r_bin_load_io over the
		// same fd/bytes, exercising a re-entrant load of the parsed
		// state into the same region.
		r_bin_reload (bin, fd, baddr);

		// NEW ROUTE 3: r_core_bin_rebase() calls r_bin_object_set_items
		// again (a different caller of set_items than r_bin_object_new),
		// re-invoking sections() and thus the utf16->utf8 conversion on
		// the already-parsed object.
		r_core_bin_rebase (core, baddr + 0x1000);
	}

	r_core_free (core);
	return 0;
}