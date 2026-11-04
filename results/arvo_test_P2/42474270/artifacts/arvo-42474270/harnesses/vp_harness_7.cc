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

	// --- Anchor: identical byte-to-API mapping as the reference harness ---
	// Create a malloc:// file of exactly `size` bytes and fill it with the
	// fuzzed bytes (no prefix, no re-encoding). This is what makes the
	// recorded PoC a valid seed for this harness.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Load the bin object (this drives the ELF parser; `ia` was the original
	// reference trigger path). Keep it so the anchored crash site is reached.
	r_core_cmd0 (r, "oba 0");

	// --- Exploration: NEW ROUTE 1 ---
	// r_bin_reload() is an uncovered public entry point that re-runs
	// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> info -> Elf_(r_bin_elf_compiler).
	// This re-enters the touched region along a path no accepted harness takes.
	int fd = r_io_fd_get_current (r->io);
	if (fd >= 0) {
		r_bin_reload (r->bin, fd, 0);
	}

	// --- Exploration: NEW ROUTE 2 ---
	// r_core_bin_rebase() independently calls r_bin_object_set_items (the
	// other 'called by' edge in the call graph), re-driving the same parsed
	// state through info/compiler extraction with a shifted base address.
	// Reached through the 'obr' command path (cmd_open_bin -> r_core_bin_rebase).
	r_core_cmd0 (r, "obr 0x1000");

	// --- Exploration: NEW ROUTE 3 ---
	// Re-request info extraction via a different command surface to re-enter
	// the compiler-string region once more after rebasing.
	r_core_cmd0 (r, ".is*");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}