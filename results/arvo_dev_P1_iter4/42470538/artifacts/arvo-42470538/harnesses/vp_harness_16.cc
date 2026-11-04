#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: reach r_str_utf16_to_utf8 through the PE version-info branch
// (bin_pe_versioninfo), a different caller than the MDMP sections() path.
//
// Anchor: keep the reference harness byte-to-API mapping exactly
//   o malloc://SIZE ; write (data,size) at 0 ; oba 0
// then EXPLORE: instead of "ia", drive the loaded binary object through
// the version-info rendering command ("iV" / "iVj") which is the public
// route into bin_pe_versioninfo -> r_str_utf16_to_utf8. This exercises the
// same unchecked-length assumption on the PE/COFF resource-directory branch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// 1) Anchor: identical byte-to-API mapping as the reference harness.
	//    The fuzzer's seeded PoC flows in here unchanged, so mutations of
	//    it can still slide into any plugin that is auto-detected.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Bind the current fd's bytes to a bin object (same as reference "oba 0").
	// This runs r_bin_load_io -> ... -> r_bin_object_set_items, i.e. the
	// whole crash region, driven by the auto-detected plugin.
	r_core_cmd0(r, "oba 0");

	// 2) EXPLORE: drive the parsed object through the PE version-info
	//    rendering path. "iV" is the public entry that reaches
	//    bin_pe_versioninfo(), which is the OTHER caller of
	//    r_str_utf16_to_utf8 named in the call graph. If the fuzzer mutates
	//    the PoC (or a fresh input) into something the PE plugin accepts
	//    with a resource/version-info block, we traverse the unchecked
	//    UTF-16 length on the PE branch instead of the MDMP branch.
	//
	//    These commands are routes NOT taken by the accepted harnesses
	//    (which only call "ia"); each goes through r_core_cmd ->
	//    r_core_cmd_subst -> cmd family -> cbin.c version-info printing.
	r_core_cmd0(r, "iV");    // version info (text)
	r_core_cmd0(r, "iVj");   // version info (json) - different render mode
	r_core_cmd0(r, "iV*");   // version info (r2 commands) - third render mode

	// Also exercise the general bin info rendering that walks resources,
	// to broaden the route into cbin.c string handling without re-running
	// the exact "ia" path the reference harness uses.
	r_core_cmd0(r, "ir");    // relocs/resources listing path

	r_core_free(r);
	return 0;
}