#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: reach sections()/r_bin_object_set_items via the mdmp plugin, driven by
// the public bin loader through the command interface, EXACTLY like the
// reference harness maps PoC bytes -> malloc:// buffer -> "oba 0".
//
// New route (not called by any accepted harness): r_core_bin_rebase, which is
// reached through the "obr" command and calls r_bin_object_set_items directly,
// re-driving the mdmp string parsing a second time along a different caller
// chain than r_bin_object_new. That exercises sections()/r_str_utf16_to_utf8
// via a path the sections-only fix at the r_bin_object_new site may not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	try {
		// Same byte-to-API mapping as the reference harness: allocate an
		// in-memory file of exactly `size` bytes and splice the fuzz bytes in.
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);

		// Carve a rebase address from the tail of the fuzz input so libFuzzer
		// owns it; this drives the NEW route (r_core_bin_rebase) with an
		// attacker-controlled baddr. Do not clamp it.
		ut64 rebase = 0;
		if (size >= 8) {
			memcpy(&rebase, data + size - 8, 8);
		} else {
			memcpy(&rebase, data, size);
		}

		// Anchor: this is the reference harness's crash trigger. "oba 0"
		// -> cmd_open_bin -> r_bin_load_io -> ... -> r_bin_object_set_items
		// -> sections -> r_str_utf16_to_utf8 for the mdmp plugin.
		r_core_cmd0(r, "oba 0");

		// New route exploration, run only if the anchor did not already crash
		// (it will on the vulnerable build; on a fixed build we continue).
		// "obr <addr>" -> cmd_open_bin -> r_core_bin_rebase ->
		// r_bin_object_set_items, re-driving the same mdmp parsers from a
		// different caller than r_bin_object_new.
		char cmd[64];
		snprintf(cmd, sizeof(cmd), "obr 0x%llx", (unsigned long long)rebase);
		r_core_cmd0(r, cmd);

		// Re-run info/section extraction after rebase so the plugin's
		// sections()/string conversion is exercised again in the rebased state.
		r_core_cmd0(r, "ia");
		r_core_cmd0(r, "iS");
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	r_core_free(r);
	return 0;
}