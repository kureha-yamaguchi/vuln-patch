#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_object_set_items via the REBASE dispatcher route.
//
// Accepted harnesses reach r_bin_object_set_items only through the load path
// (r_bin_object_new). This harness opens the same bytes, then drives the
// *second* dispatcher entry: r_core_bin_rebase -> r_bin_object_set_items,
// which unconditionally re-invokes every cp->sections / cp->strings / cp->info
// callback on the already-parsed object. A fix that only hardens the mdmp
// load path, or that bounds-checks once during the first set_items, is tested
// here against a re-dispatch at a fuzz-controlled base address.
//
// Route-in functions not used by accepted harnesses on this path:
//   r_bin_object_set_items is re-entered via r_core_bin_rebase (obr) AND via
//   r_bin_use_arch (oa), neither of which the load-path harnesses exercise.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1u << 20)) {
		return 0;
	}

	// Carve a fuzz-controlled rebase base address from the first 8 bytes.
	// Give the fuzzer the whole range (no clamping to "safe" values): the
	// rebased dispatch must see whatever the input dictates.
	ut64 rebase = 0;
	{
		size_t n = (size >= 8) ? 8 : size;
		for (size_t i = 0; i < n; i++) {
			rebase = (rebase << 8) | (ut64)data[i];
		}
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: raw bytes placed in
	// a malloc:// buffer, no re-encoding, no length prefix. This keeps the
	// recorded PoC a valid seed.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// First dispatch: normal load path (r_bin_load_io -> r_bin_object_new ->
	// r_bin_object_set_items). Magic in the fuzz bytes selects the plugin,
	// exactly as the PoC selects mdmp.
	r_core_cmd0(r, "oba 0");

	// NEW ROUTE: re-enter the dispatcher via the rebase entry point.
	// cmd_open_bin's "obr" branch calls r_core_bin_rebase(core, baddr),
	// which calls r_bin_object_set_items on the EXISTING object a second
	// time, re-running every plugin callback (sections/strings/info) against
	// the same buffer at a new base. This is a distinct call path into the
	// crash region (r_core_bin_rebase -> r_bin_object_set_items) that no
	// accepted harness drives.
	{
		char cmd[64];
		snprintf(cmd, sizeof(cmd), "obr 0x%llx", (unsigned long long)rebase);
		r_core_cmd0(r, cmd);
	}

	// Also exercise r_bin_use_arch's dispatch path (oa): forcing an arch/bits
	// on the loaded file routes back through r_bin_object_new ->
	// r_bin_object_set_items with the same unchecked plugin callbacks, a
	// further route-in function the load-path harnesses do not touch.
	r_core_cmd0(r, "oa 0");

	// Touch info/sections rendering so the re-dispatched plugin outputs are
	// actually walked (strings/sections callbacks feeding r_str_utf16_to_utf8
	// for mdmp or PE version info).
	r_core_cmd0(r, "iS");
	r_core_cmd0(r, "iz");

	r_core_free(r);
	return 0;
}