#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: drive the minidump (MDMP magic) sections() path, which hands a
// file-controlled UTF-16 RVA/length straight into r_str_utf16_to_utf8
// without bounds-checking against the allocated buffer.
//
// Anchor: keep the reference harness's exact byte-to-API mapping so the
// recorded PoC is still valid:
//   o malloc://<size> ; r_io_write_at(io,0,Data,Size) ; oba 0
// This is what routes cmd_open_bin -> r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
// -> cp->sections (bin_mdmp sections()).
//
// Exploration (new route): before the anchored oba, drive the SAME bytes
// through r_bin_reload(), a second, independent caller of r_bin_load_io
// not exercised by any accepted harness. On the fixed build (where the
// known crash is gone) this re-parses the mdmp directory through the same
// set_items -> sections dispatcher from a different entry point.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// --- feed the bytes exactly as the reference harness does ---
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Obtain the fd that backs the malloc:// buffer we just opened.
	int fd = r_io_fd_get_current (core->io);

	// --- EXPLORATION: new route into the region via r_bin_reload() ---
	// r_bin_reload -> r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> set_items -> sections.
	// This is a distinct public entry point from cmd_open_bin's route.
	// Carve a base address from the first bytes so libFuzzer can vary the
	// load/base address that feeds the RVA arithmetic in the plugin.
	if (fd >= 0) {
		ut64 baddr = 0;
		if (size >= 8) {
			baddr = (ut64)data[4]
				| ((ut64)data[5] << 8)
				| ((ut64)data[6] << 16)
				| ((ut64)data[7] << 24);
		}
		// Drive the same bytes through the reload path first.
		r_bin_reload (core->bin, fd, baddr);
	}

	// --- ANCHOR: reproduce the recorded PoC mapping exactly ---
	// 'oba 0' -> cmd_open_bin -> r_bin_load_io on the current fd; the 'MDMP'
	// magic selects bin_mdmp and the directory-driven sections() overreads.
	r_core_cmd0 (core, "oba 0");

	// Further exploration left for the fixed build: exercise the sections /
	// strings / info callbacks again through the bin listing dispatcher,
	// which re-walks plugin outputs over the same buffer.
	r_core_cmd0 (core, ".is*");
	r_core_cmd0 (core, "iS");

	r_core_free (core);
	return 0;
}