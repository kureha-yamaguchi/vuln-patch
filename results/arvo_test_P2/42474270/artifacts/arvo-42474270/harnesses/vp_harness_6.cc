#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	if (Size < 1) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes->IO mapping as the reference harness (malloc:// of Size,
	// whole input written at offset 0), but opened through the RCoreFile API
	// so the core tracks it as the current file.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned int)Size);
	RCoreFile *cf = r_core_file_open (r, uri, R_PERM_RW, 0);
	if (!cf) {
		r_core_free (r);
		return 0;
	}
	r_io_write_at (r->io, 0, Data, Size);

	// New route: r_core_bin_load -> r_core_file_do_load_for_io_plugin ->
	// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> info -> r_bin_elf_compiler
	r_core_bin_load (r, NULL, 0);

	// Second route into r_bin_object_set_items (re-runs info()/compiler
	// parsing on the already loaded object with a different base address).
	ut64 rebase = 0x10000;
	if (Size >= 2) {
		rebase = ((ut64)Data[Size - 1] << 12) | 0x400000;
	}
	r_core_bin_rebase (r, rebase);

	// Exercise info consumers on the loaded object.
	r_core_cmd0 (r, "iI");
	r_core_cmd0 (r, "iS");

	r_core_free (r);
	return 0;
}