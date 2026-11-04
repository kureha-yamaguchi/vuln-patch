#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_object_set_items — reached via r_bin_load_io -> r_bin_object_new.
// Anchor: keep the reference harness byte-to-API mapping (o malloc:// + write + oba 0)
// so the recorded MDMP PoC still drives sections() -> r_str_utf16_to_utf8.
// New route: r_bin_reload (public entry, uncovered) which calls r_bin_load_io
// again on the same fd, re-running r_bin_object_new -> r_bin_object_set_items
// and re-invoking the plugin's string/section callbacks on the same unvalidated buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- Anchor: same mapping as the reference harness ---------------------
	// Allocate an in-memory file sized to the input, write the raw bytes in.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Determine the current fd so we can drive the uncovered public entry too.
	int fd = r_io_fd_get_current(r->io);

	// --- New route (run BEFORE the anchored crash so it is real work on the
	// fixed build): r_bin_reload is a public entry into r_bin_load_io ->
	// r_bin_object_new -> r_bin_object_set_items, not called by any accepted
	// harness. Drive the same bytes through it first. On the vulnerable build
	// the crash may already fire here, inside sections()/r_str_utf16_to_utf8,
	// giving a crash stack that enters the region via a different entry path
	// (r_bin_reload instead of cmd_open_bin). ----------------------------------
	if (fd >= 0) {
		// Carve a baseaddr from the fuzz bytes so the fuzzer controls rebasing
		// of the freshly parsed object (REBASE_PADDR in r_bin_object_set_items).
		ut64 baddr = 0;
		if (size >= 8) {
			memcpy(&baddr, data, sizeof(baddr));
		}
		// r_bin_reload re-runs object creation + set_items on the same fd.
		r_bin_reload(r->bin, fd, baddr);
	}

	// --- Anchored crash path (exact reference mapping): oba 0 -> cmd_open_bin
	// -> r_bin_load_io -> ... -> r_bin_object_set_items -> cp->sections. -------
	r_core_cmd0(r, "oba 0");

	// Exercise additional plugin callbacks reached through r_bin_object_set_items
	// on the parsed object (strings/symbols/info branches).
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}