#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: reach r_str_utf16_to_utf8 via bin_pe_versioninfo (PE resource path),
// a different dialect/caller than the mdmp PoC site.
//
// Anchor: keep the reference harness's exact byte-to-API mapping
//   (o malloc://N ; write raw bytes ; oba 0) so the recorded PoC still
//   drives the same parse. Then EXPLORE: instead of "ia", issue the
//   info/version-info commands ("iV", "i", "ii", "is") so that, for a PE
//   container, the plugin walks the resource directory and hands
//   file-derived UTF-16 offsets/lengths to r_str_utf16_to_utf8.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Quiet, non-interactive, no project/rc side effects.
	r_config_set_i (r->config, "scr.interactive", 0);
	r_config_set_i (r->config, "scr.color", 0);
	r_config_set (r->config, "cfg.fortunes", "false");
	// Make sure strings/sections/info callbacks actually run.
	r_config_set_i (r->config, "bin.strings", 1);

	// ---- Anchor: identical byte-to-API mapping as the reference harness ----
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);
	r_core_cmd0 (r, "oba 0");

	// ---- Explore: drive the PE version-info / info / section parsers ----
	// These commands route into r_core_bin_info -> bin_pe_versioninfo and
	// the sections/strings plugin callbacks, which pass file-controlled
	// UTF-16 offsets/lengths into r_str_utf16_to_utf8. This is a route the
	// accepted "ia" harness does not take.
	r_core_cmd0 (r, "iV");   // version info (PE VS_VERSIONINFO -> utf16->utf8)
	r_core_cmd0 (r, "iVj");  // JSON variant, same parse, different formatter
	r_core_cmd0 (r, "i");    // general info
	r_core_cmd0 (r, "ii");   // imports
	r_core_cmd0 (r, "is");   // symbols
	r_core_cmd0 (r, "iS");   // sections (routes through cp->sections)
	r_core_cmd0 (r, "iz");   // strings in data sections (cp->strings path)
	r_core_cmd0 (r, "ir");   // resources / relocs depending on plugin

	r_core_free (r);
	return 0;
}