#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Sibling-bug harness for the heap-buffer-overflow in r_str_utf16_to_utf8,
// reached through the bin loader when a crafted file is parsed.
//
// The reference harness went:  "oba 0"  then  "ia".
// The crash frame chain shows the overflow originates while r_bin_object_set_items
// walks a plugin's sections()/info()/strings() callback, which hands an
// unbounded UTF-16 buffer to r_str_utf16_to_utf8.  The root cause is a length
// assumption: a callback passes a src pointer whose len_src exceeds the bytes
// actually backing it (e.g. a size field read from the file, not from the buffer).
//
// To hunt siblings we keep the same bytes->API mapping (malloc:// + write_at +
// load the bin), but we drive the parsed state through DIFFERENT entry paths and
// evaluation modes than the reference harness, so the fix (if it only hardened
// the "ia" path) can be probed from r_bin_reload, r_core_bin_rebase, and the
// various info/section/string dumping commands that each re-enter
// r_bin_object_set_items and its plugin callbacks.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Keep radare2 quiet-ish and non-interactive.
	r_config_set_i(core->config, "scr.interactive", 0);
	r_config_set_i(core->config, "scr.color", 0);
	r_config_set_i(core->config, "cfg.fortunes", 0);
	// Turn on string/section/relocs rules so r_bin_object_set_items exercises
	// the maximum number of plugin callbacks (sections, strings, info...).
	r_config_set_i(core->config, "bin.rawstr", 1);

	// Same bytes-to-API mapping as the reference harness: a malloc:// backing
	// of exactly `size` bytes, filled with the fuzzed input verbatim.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);
	r_core_cmdf(core, "o %s", uri);
	r_io_write_at(core->io, 0, data, size);

	// Anchor: the recorded PoC was shaped for exactly this load path.
	r_core_cmd0(core, "oba 0");

	// EXPLORE around the anchor: re-enter the bin object creation / item-setting
	// code through several distinct entry points and evaluation modes.  Each of
	// these drives r_bin_object_set_items and the plugin callbacks again, along
	// paths the reference "ia" harness does not take.

	// 1) Info dump (reaches cp->info, which on several plugins builds strings
	//    from in-file UTF-16 fields -> r_str_utf16_to_utf8).
	r_core_cmd0(core, "i");
	r_core_cmd0(core, "iI");
	r_core_cmd0(core, ".is*");

	// 2) Section listing (the crash-frame 'sections' callback).
	r_core_cmd0(core, "iS");
	r_core_cmd0(core, "iSS");

	// 3) Imports / symbols / relocs / classes / strings callbacks.
	r_core_cmd0(core, "ii");
	r_core_cmd0(core, "is");
	r_core_cmd0(core, "ir");
	r_core_cmd0(core, "ic");
	r_core_cmd0(core, "iz");
	r_core_cmd0(core, "izz");

	// 4) Resource / versioninfo dump — bin_pe_versioninfo is the direct caller
	//    of r_str_utf16_to_utf8 in the static call graph.
	r_core_cmd0(core, "iV");
	r_core_cmd0(core, "iR");

	// 5) Re-enter via rebase, which calls r_bin_object_set_items again on an
	//    already-parsed object (different call order into the touched region).
	r_core_cmd0(core, "obr 0");
	r_core_cmd0(core, "ob");

	// 6) Reload the bin from the same fd (r_bin_reload -> r_bin_load_io ->
	//    r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new).
	r_core_cmd0(core, "ob-*");
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "i");

	// 7) Finally the original analysis mode the reference harness used, so the
	//    seeded PoC still reproduces its exact reachability if nothing else does.
	r_core_cmd0(core, "ia");

	r_core_free(core);
	return 0;
}