#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H9: bin_pe_versioninfo — drive the PE version-info print path ("iV") after
// opening the fuzzed PE buffer. This reaches the PE parser (bin_pe_init ->
// bin_pe_get_certificate -> r_buf_read, the anchored crash) on the way in via
// the same oba/ob open that the reference harness uses, then explores the
// cbin.c version-info walker through r_core_bin / the "iV" command — a public
// entry point not exercised by the accepted set.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping EXACTLY:
	// create a malloc:// of the input size, write the raw bytes at 0.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: open the bytes as a bin (this drives bin_pe_init ->
	// bin_pe_get_certificate -> r_buf_read, the PoC crash site).
	r_core_cmd0(r, "oba 0");

	// Explore the NEW route: version-info print path (bin_pe_versioninfo in
	// cbin.c). "iV" walks the sdb-stored VS_VERSIONINFO structure, trusting
	// file-derived counts/sizes — the same "trust the file-stated size" class.
	// Drive both text and JSON modes to cover both IS_MODE_* branches.
	r_core_cmd0(r, "iV");
	r_core_cmd0(r, "iVj");

	r_core_free(r);
	return 0;
}