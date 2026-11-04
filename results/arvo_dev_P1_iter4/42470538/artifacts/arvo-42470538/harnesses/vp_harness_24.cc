#include <stdio.h>
#include <r_core.h>

// Anchor: the reference harness maps (data,size) into an in-memory malloc://
// file, writes the raw bytes at offset 0, then runs "oba 0" which drives
// cmd_open_bin -> r_bin_load_io -> ... -> r_bin_object_new -> set_items ->
// sections() -> r_str_utf16_to_utf8. We keep that byte-to-API mapping intact.
//
// Exploration (H6): r_bin_object_new is re-entered through alternate entry
// points. Instead of a single "oba 0", drive the SAME bytes through
// r_bin_reload (reload-from-fd path) which calls r_bin_load_io independently,
// and through "obr" (r_core_bin_rebase -> r_bin_object_set_items -> sections),
// a sibling route into set_items that no accepted harness uses. These re-make
// the "string RVA stays inside buf" assumption on every entry point.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: malloc:// file sized to input,
	// raw bytes written at offset 0, no prefix/re-encoding.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	if (size) {
		r_io_write_at (r->io, 0, data, size);
	}

	int fd = r_io_fd_get_current (r->io);

	// Route 1 (new): reload the binary from the current fd. r_bin_reload
	// calls r_bin_load_io on its own, re-entering r_bin_object_new ->
	// set_items -> sections for the MDMP/other plugin dialect.
	if (fd >= 0) {
		r_bin_reload (r->bin, fd, UT64_MAX);
	}

	// Route 2 (anchor): the exact reference mapping that the recorded PoC
	// was shaped for. cmd_open_bin -> r_bin_load_io -> ... -> sections().
	r_core_cmd0 (r, "oba 0");

	// Route 3 (new sibling into set_items): r_core_bin_rebase ("obr")
	// re-runs r_bin_object_set_items -> cp->sections on the parsed object,
	// re-making the unchecked-RVA assumption on a different call path.
	r_core_cmd0 (r, "obr 0");

	// Still exercise the info/string-emitting command as the reference does.
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}