#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2 route: load the fuzz bytes exactly like the reference harness
// (malloc:// + raw write + "oba 0"). Then, besides the generic "ia", drive the
// PE VS_VERSION_INFO printer (bin_pe_versioninfo -> r_str_utf16_to_utf8)
// through the "iV" family. Every UTF-16 length/offset field that the version
// info walker trusts comes straight from the fuzz bytes, unclamped.
// A rebase ("obr") re-runs r_bin_object_set_items on the same parsed state,
// and the version-info printer runs again on the rebased object.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	if (!Data || Size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}
	r_config_set_i (r->config, "scr.interactive", 0);

	// Same bytes-to-API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)Size);
	r_io_write_at (r->io, 0, Data, (int)Size);

	r_core_cmd0 (r, "oba 0");

	// Version info in each output mode: plain, JSON, radare commands.
	// Each mode walks the VS_VERSION_INFO tree and converts UTF-16 keys and
	// values whose lengths come from the file.
	r_core_cmd0 (r, "iV");
	r_core_cmd0 (r, "iVj");
	r_core_cmd0 (r, "iV*");

	// Generic info (the reference path), then sections.
	r_core_cmd0 (r, "ia");
	r_core_cmd0 (r, "iS");

	// Rebase: re-runs r_bin_object_set_items on the same object, then walk
	// version info again on the rebased state.
	r_core_cmd0 (r, "obr 0x10000");
	r_core_cmd0 (r, "iVj");

	r_cons_reset ();
	r_core_free (r);
	return 0;
}