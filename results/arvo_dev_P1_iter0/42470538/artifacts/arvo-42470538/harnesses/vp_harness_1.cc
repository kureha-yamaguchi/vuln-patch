#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Sibling-bug harness for the mdmp/sections -> r_str_utf16_to_utf8
// heap-buffer-overflow. The root cause: a bin plugin's sections()/info()
// path hands an attacker-sized / mis-bounded UTF-16 buffer to
// r_str_utf16_to_utf8, which reads past the end. We open the fuzzed bytes
// as a binfile and drive the bin object creation + analysis + info/section
// extraction through the public RCore command API, the same way the
// reference harness feeds (data,size) via "malloc://".
//
// We diverge from the reference target by:
//   - driving multiple bin load / rebase / reopen entry points
//   - requesting info ("ia", "ii", "iV", "iz", "iS", "is") which exercise
//     the plugin info/string/section callbacks that funnel into the
//     utf16->utf8 conversion
//   - re-entrant reload to re-run object_set_items on the same bytes

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep things deterministic and quiet; avoid interactive prompts.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_i (core->config, "cfg.debug", 0);
	// Encourage string/section/reloc extraction so the plugin callbacks
	// that reach r_str_utf16_to_utf8 actually get invoked.
	r_config_set_i (core->config, "bin.strings", 1);
	r_config_set_i (core->config, "bin.rawstr", 0);

	// 1) Carve: use the whole payload as the file bytes (same mapping as
	//    the reference harness — no length prefix, no re-encoding).
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// 2) Drive the bin object creation path (cmd_open_bin -> r_bin_load_io
	//    -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	//    r_bin_object_set_items -> plugin sections()/info()).
	r_core_cmd0 (core, "oba 0");

	// Now hit the info / section / string extraction surfaces which are the
	// ones that funnel UTF-16 data into r_str_utf16_to_utf8 (version info,
	// sections, strings).
	r_core_cmd0 (core, "ia");
	r_core_cmd0 (core, "ii");
	r_core_cmd0 (core, "iV");   // version info -> bin_pe_versioninfo -> utf16
	r_core_cmd0 (core, "iS");
	r_core_cmd0 (core, "is");
	r_core_cmd0 (core, "iz");
	r_core_cmd0 (core, "il");
	r_core_cmd0 (core, "iH");
	r_core_cmd0 (core, "ir");

	// 3) Explore sibling entry points into the same region: rebase (which
	//    re-runs r_bin_object_set_items) and a second oba to force another
	//    object creation on the same bytes.
	r_core_cmd0 (core, "obr 0x1000");
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "iV");
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}