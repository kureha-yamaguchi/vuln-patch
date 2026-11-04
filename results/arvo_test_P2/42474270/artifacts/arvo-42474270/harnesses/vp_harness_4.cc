#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping EXACTLY:
	// open a malloc:// of Size, then write the raw bytes to offset 0.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// NEW ROUTE: instead of "oba 0" + "ia", drive the bin load through
	// r_bin_open_io via a different cmd_open_bin entry ("oba 0 " variants are
	// internal), and additionally exercise r_core_bin_load / r_bin_reload style
	// public entry points so the parsed ELF state reaches info()->compiler
	// through a path the accepted harness does not take.

	// Reach cmd_open_bin -> r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> info -> compiler.
	// Use the current fd so r_bin_open_io runs on our malloc:// buffer.
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		RBinOptions opt;
		r_bin_options_init(&opt, fd, 0, 0, r->bin->rawstr);
		// Public entry point not used by the accepted harness.
		r_bin_open_io(r->bin, &opt);
	}

	// Drive info extraction (which calls Elf_(r_bin_elf_compiler)) through
	// r_core_cmd_str_pipe — an uncovered route-in into r_core_cmd_subst — so
	// the compiler region is entered from a different command dispatch path.
	char *out = r_core_cmd_str_pipe(r, "ia");
	free(out);

	// Also hit r_core_bin_rebase -> r_bin_object_set_items -> info, another
	// distinct caller of the touched region.
	r_core_cmd0(r, "obr 0");

	// And the straightforward info command as a final re-entrant pass so the
	// parsed state is driven through the compiler extraction twice.
	r_core_cmd0(r, "iI");

	r_core_free(r);
	return 0;
}