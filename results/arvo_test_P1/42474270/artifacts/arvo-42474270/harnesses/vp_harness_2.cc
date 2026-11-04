#include <stdio.h>
#include <r_core.h>

// Route-in diversity harness.
//
// The reference harness reaches Elf32_r_bin_elf_compiler via:
//   r_core_cmd0(r, "oba 0")  ->  cmd_open -> cmd_open_bin -> r_bin_open_io
//   -> r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
//   -> info -> Elf32_r_bin_elf_compiler
//
// This harness takes a DIFFERENT public route into the exact same region:
//   r_bin_open_io is also reachable from r_bin_reload() and r_core_bin_load().
// Instead of the "oba" command path we drive the parse through
//   r_core_bin_load()  (public API, libr/core/cfile.c, uncovered)
// and through r_bin_reload() (public API, libr/bin/bin.c, uncovered), both of
// which funnel into r_bin_open_io -> r_bin_object_set_items -> info along a
// path cmd_open_bin never touches. Same root cause (ELF compiler note parse
// in the "any" / elf info() path writing past a heap allocation), different
// entry function, so the fix is exercised along an unhardened route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Anchor: same bytes-to-API mapping as the reference harness.
	// Create a malloc:// backed file sized to the input and write the
	// PoC bytes verbatim at offset 0.
	char uri[128];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)size);
	r_core_cmdf (core, "o %s", uri);
	r_io_write_at (core->io, 0, data, size);

	// Grab the fd of the file we just opened.
	int fd = r_io_fd_get_current (core->io);

	// ROUTE 1 (new): drive the parse through the public r_core_bin_load()
	// entry point. This flows into the bin loading machinery and ultimately
	// into r_bin_object_set_items -> info along a path cmd_open_bin does not
	// take. r_core_bin_load is in the uncovered 'route-in' list.
	ut64 baddr = r_config_get_i (core->config, "bin.baddr");
	r_core_bin_load (core, NULL, baddr);

	// ROUTE 2 (new): force a reload of the bin for this fd directly through
	// the public r_bin_reload() API, which calls r_bin_open_io itself. This
	// re-enters r_bin_object_new / r_bin_object_set_items / info a second
	// time (re-entrant use of the same parsed state), again bypassing the
	// cmd_open_bin command path entirely.
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, baddr);
	}

	// ROUTE 3 (new): also exercise r_bin_open directly via a RBinOptions set
	// up against the same fd, which is yet another caller of r_bin_open_io.
	if (fd >= 0) {
		RBinOptions opt;
		r_bin_options_init (&opt, fd, baddr, 0, core->bin->rawstr);
		r_bin_open_io (core->bin, &opt);
	}

	r_core_free (core);
	return 0;
}