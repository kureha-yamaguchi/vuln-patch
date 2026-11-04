#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Open a malloc:// io descriptor sized to the input, then write the
	// fuzzed bytes into it. This mirrors the reference harness's bytes->API
	// mapping (raw bytes, no re-encoding), so the recorded PoC stays valid.
	char uri[128];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);

	RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free(core);
		return 0;
	}
	r_io_write_at(core->io, 0, data, size);

	int fd = desc->fd;

	// NEW ROUTE: drive the bytes into the bin loader through r_bin_open(),
	// a public entry point distinct from r_bin_open_io / the core 'oba'
	// command used by the accepted harnesses. r_bin_open() does its own
	// RBinOptions handling and then funnels into r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler, the
	// crash region, along a call path no accepted harness exercises.
	RBinOptions opt;
	r_bin_options_init(&opt, fd, 0, 0, core->bin->rawstr);
	// r_bin_open resolves the fd/uri through the io binding itself.
	r_bin_open(core->bin, uri, &opt);

	// Also exercise r_bin_reload(): another uncovered route-in into
	// r_bin_open_io that re-parses the same bytes, giving a second,
	// re-entrant trip through the same object-setup region.
	r_bin_reload(core->bin, fd, 0);

	// Enumerate the loaded bin objects: drives r_core_bin_list, touching
	// the freshly-populated RBinInfo (the struct whose compiler field the
	// crash corrupts) via a different consumer than 'ia'.
	r_core_bin_list(core, 'q');

	r_core_free(core);
	return 0;
}