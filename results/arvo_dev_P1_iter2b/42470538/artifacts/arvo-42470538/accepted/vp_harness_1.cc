#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Direct route into the MDMP section parser (bin_mdmp.c:sections ->
// r_str_utf16_to_utf8) through the same bytes->IO mapping as the reference
// harness: open malloc://Size, write the raw fuzz bytes at 0, then "oba 0".
// After the initial load, re-drive the parsed object through further views
// that also convert UTF-16 names (sections, versioninfo, libs, rebase that
// re-runs r_bin_object_set_items, and a second load at another address).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!data || size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}
	r_core_cmd0 (r, "e scr.interactive=false");
	r_core_cmd0 (r, "e scr.color=0");

	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, (int)size);

	// Primary load: reaches r_bin_load_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> plugin sections().
	r_core_cmd0 (r, "oba 0");

	// Drive the same parsed state through other consumers.
	r_core_cmd0 (r, "ia");
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "iSj");
	r_core_cmd0 (r, "il");
	r_core_cmd0 (r, "iV");     // version info (bin_pe_versioninfo -> utf16 conv)
	r_core_cmd0 (r, "iVj");
	r_core_cmd0 (r, "ob");

	// Rebase re-runs r_bin_object_set_items on the existing object.
	r_core_cmd0 (r, "obr 0x10000");
	r_core_cmd0 (r, "iS");

	// Re-entrant load of the same bytes at a different base address.
	r_core_cmd0 (r, "oba 0x400000");
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "iV");

	r_core_free (r);
	return 0;
}