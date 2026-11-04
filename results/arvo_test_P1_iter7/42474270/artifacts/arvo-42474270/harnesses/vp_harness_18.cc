#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: identical byte-to-API mapping as the reference harness ----
	// open an in-memory file sized exactly to the input, splice the raw bytes
	// verbatim at offset 0 (no prefix, no re-encode), then drive the bin
	// open/parse path that reaches ELF info() -> Elf32_r_bin_elf_compiler.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Determine the current fd so we can also exercise the sibling entry point.
	int fd = r_io_fd_get_current(r->io);

	// ---- NEW ROUTE (before the anchored crash site): r_bin_reload ----
	// r_bin_reload() is a public entry point not used by any accepted harness.
	// It calls r_bin_open_io() just like cmd_open_bin does, so the same parsed
	// ELF section-table state is driven into r_bin_object_set_items -> info()
	// -> the compiler extractor, but via a distinct call chain. The PoC's ELF
	// is parsed here first; on a fixed build this returns and we continue.
	if (fd >= 0) {
		// baseaddr carved from fuzz bytes (full range, unclamped) so the
		// reload's load/base arithmetic is probed by mutations.
		ut64 baddr = 0;
		if (size >= 8) {
			memcpy(&baddr, data, 8);
		}
		r_bin_reload(r->bin, fd, baddr);
	}

	// ---- ANCHOR CONTINUES: the reference harness's exact drive sequence ----
	// This is the path the recorded PoC was shaped for; keep it verbatim so the
	// seed reproduces the original route into info()/Elf32_r_bin_elf_compiler.
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}