#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: drive r_str_utf16_to_utf8 through the PE versioninfo path.
// Keep the reference harness byte->API mapping exactly (malloc://, write_at,
// oba 0), so the recorded MDMP PoC still reaches the mdmp sections() site.
// Then additionally exercise the PE/versioninfo route via "iV" / "ia", so a
// fuzzer-crafted PE with a malformed VS_VERSIONINFO resource can reach
// r_str_utf16_to_utf8 with an unchecked length (the H2 sibling).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- Anchor: identical byte-to-API mapping as the reference harness ---
	// open a malloc:// buffer of the exact input size and write the raw bytes.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// load bin from the opened buffer at offset 0 (same as reference "oba 0")
	r_core_cmd0(r, "oba 0");

	// --- Explore: drive the parsed object through multiple info extractors ---
	// "ia" is the generic info-all (reference harness used this);
	// "iV" specifically triggers bin_pe_versioninfo -> r_str_utf16_to_utf8,
	// the H2 sibling site. Both are no-ops for plugins that don't implement
	// them, so they are safe to call unconditionally.
	r_core_cmd0(r, "ia");
	r_core_cmd0(r, "iV");
	r_core_cmd0(r, "is");   // symbols/sections info path
	r_core_cmd0(r, "iS");   // sections
	r_core_cmd0(r, "iz");   // strings path (cp->strings sibling)

	r_core_free(r);
	return 0;
}