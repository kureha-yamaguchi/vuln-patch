#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Root-cause probe: the MDMP plugin's sections() callback feeds module-name
// data located through attacker-controlled offsets/lengths into
// r_str_utf16_to_utf8, reading past the RBuffer allocated in
// r_bin_mdmp_new_buf. The bytes go into the target exactly the way the
// reference harness puts them there (malloc:// + r_io_write_at + "oba 0"),
// so the recorded PoC stays a valid seed. After that, the same parsed object
// is driven through more consumers: section listing in several output modes,
// rebase (which re-runs r_bin_object_set_items), and a second load at a
// non-zero base address.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, (int)size);

	// Primary route: cmd_open_bin -> r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> plugin sections() -> r_str_utf16_to_utf8.
	r_core_cmd0 (r, "oba 0");

	// Consume the parsed state through several readers of the section list
	// and the object metadata.
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "iSj");
	r_core_cmd0 (r, "iS*");
	r_core_cmd0 (r, "ia");

	// Rebase walks back into r_bin_object_set_items on the existing object.
	r_core_cmd0 (r, "obr 0x10000");
	r_core_cmd0 (r, "iSj");

	// Reload at a different base address: a second pass through
	// r_bin_load_io / r_bin_object_new on the same bytes.
	r_core_cmd0 (r, "oba 0x400000");
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "ij");

	r_core_free (r);
	return 0;
}