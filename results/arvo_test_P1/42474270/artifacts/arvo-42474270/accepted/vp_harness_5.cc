#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// 1) Anchor: same bytes-to-API mapping as the reference harness.
	//    Create a malloc:// backing of exactly `size` bytes and fill it.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Get the current fd so we can drive r_bin_open_io ourselves through
	// a route the reference harness does not take: r_bin_options_init +
	// r_bin_open_io with a non-zero baseaddr derived from the fuzzed input.
	int fd = r_io_fd_get_current (core->io);
	if (fd >= 0) {
		ut64 baddr = ((ut64)data[0] << 24) | ((ut64)data[1] << 16) |
		             ((ut64)data[2] << 8) | (ut64)data[3];
		// keep baddr modest so load math stays sane but still differs
		baddr &= 0xffff;

		RBinOptions opt;
		r_bin_options_init (&opt, fd, baddr, 0, core->bin->rawstr);
		// This drives get_plugin -> r_bin_file_new_from_bytes ->
		// r_bin_object_new -> r_bin_object_set_items -> info ->
		// Elf32_r_bin_elf_compiler, the exact crash chain, but via a
		// direct r_bin_open_io call with a fuzzer-chosen baseaddr rather
		// than the cmd_open_bin "oba 0" path the reference harness uses.
		r_bin_open_io (core->bin, &opt);
	}

	// 2) NEW ROUTE: r_core_bin_rebase re-runs r_bin_object_set_items on the
	//    already-loaded object, which calls info()/Elf32_r_bin_elf_compiler
	//    again along a path no accepted harness reaches. Feed it a
	//    fuzzer-derived rebase address so the mutator can explore it.
	{
		ut64 rebase = ((ut64)data[size - 1] << 8) | (ut64)data[size - 2 < size ? size - 2 : 0];
		rebase &= 0xffff;
		r_core_bin_rebase (core, rebase);
	}

	// 3) Also exercise the sibling public reload entry point, which routes
	//    through r_bin_reload -> r_bin_open_io into the same region.
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, 0);
	}

	// Finally touch the analysis command so later mutations can diverge.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}