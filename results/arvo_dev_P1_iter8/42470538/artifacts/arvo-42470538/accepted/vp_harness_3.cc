#include <stdio.h>
#include <r_core.h>

// H3: drive the PE VS_VERSIONINFO path -> bin_pe_versioninfo -> r_str_utf16_to_utf8.
// Route: feed raw bytes into an in-memory file exactly as the reference harness
// does (malloc://, write_at, oba 0), then additionally run "iV" which triggers
// the PE versioninfo string conversion that reaches r_str_utf16_to_utf8 with a
// file-controlled wide-string length/offset. We keep the reference harness's
// byte-to-API mapping intact so the recorded PoC remains a valid seed, and add
// the new route (iV / cbin versioninfo) around it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same byte-to-API mapping as the reference harness: write the whole
	// fuzz buffer into an in-memory file and bind the bin to it at offset 0.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");

	// Original reference route (keeps the recorded PoC crashing on vuln build).
	r_core_cmd0(r, "ia");

	// NEW ROUTE: exercise the PE version-info / resource string path, which is
	// the only indexed caller of r_str_utf16_to_utf8 (bin_pe_versioninfo).
	// These drive the same bytes deeper through cbin's versioninfo printer.
	r_core_cmd0(r, "iV");
	r_core_cmd0(r, "iVj");
	r_core_cmd0(r, "iV*");

	r_core_free(r);
	return 0;
}