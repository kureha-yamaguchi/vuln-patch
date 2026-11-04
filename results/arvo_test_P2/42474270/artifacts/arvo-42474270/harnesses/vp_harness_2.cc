#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Sibling-route harness for the .comment / Elf_(r_bin_elf_compiler) region.
//
// The reference harness reaches the compiler-string reader through the command
// dispatcher ("oba 0" + "ia"), i.e. cmd_open -> cmd_open_bin -> r_bin_open_io.
// This harness instead opens a DIFFERENT public route into the exact same
// touched region: it drives the fuzzed ELF bytes through r_bin_open() /
// r_bin_reload() (the libr/bin public API, not the core command interpreter),
// which flows r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes ->
// r_bin_object_new -> r_bin_object_set_items -> info() ->
// Elf_(r_bin_elf_compiler). None of the accepted harnesses call r_bin_open /
// r_bin_reload / r_bin_options_init / r_io_open directly, so this is a new
// route through the under-fuzzed bin layer.
//
// The PoC-byte mapping is preserved: the raw (data,size) become the file
// contents via malloc:// + r_io_write_at, exactly as the reference harness does.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (4 * 1024 * 1024)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Create a malloc:// backing of the exact fuzzed size, then write the raw
	// PoC bytes into it unmodified (same bytes-to-API mapping as the seed).
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);

	RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free(core);
		return 0;
	}
	r_io_write_at(core->io, 0, data, size);

	// New route: drive the bin layer directly via the public r_bin_open API.
	RBinOptions opt;
	r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);

	// r_bin_open -> r_bin_open_io -> ... -> info() -> Elf_(r_bin_elf_compiler)
	r_bin_open(core->bin, uri, &opt);

	// Sibling re-entrant route: r_bin_reload re-runs r_bin_open_io on the same
	// fd, exercising the touched region a second time against cached state.
	r_bin_reload(core->bin, desc->fd, 0);

	r_core_free(core);
	return 0;
}