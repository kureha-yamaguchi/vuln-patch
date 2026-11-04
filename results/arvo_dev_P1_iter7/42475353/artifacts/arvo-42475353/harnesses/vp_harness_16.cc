#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H9: bin_pe_versioninfo — drive the PE-parsed state through the info/version
// print path ("iV"), a route no accepted harness takes. The version/resource
// walk trusts file-stated counts and sizes (num_version/num_stringtable/
// num_string) pulled from sdb produced during PE parsing — the same
// "trust the file-stated size/count" assumption as the certificate underflow.
//
// We keep the reference harness's byte-to-API mapping EXACTLY so the recorded
// PoC still reaches bin_pe_get_certificate the same way (malloc:// + write +
// "oba 0"), then EXPLORE by driving the parsed object through the version-info
// print command instead of "ia".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: an in-memory file sized to the
	// input, with the raw fuzz bytes written at offset 0.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: load the binary object from fd 0 exactly as the reference
	// harness does. On the vulnerable build the recorded PoC crashes here,
	// inside bin_pe_init -> bin_pe_get_certificate -> r_buf_read.
	r_core_cmd0(r, "oba 0");

	// EXPLORE: new route into the region. Drive the same parsed PE state
	// through the version-info print path, which walks the sdb populated by
	// PE resource/version parsing. This is bin_pe_versioninfo (H9), a
	// parallel site reached by a public entry point ("iV") that no accepted
	// harness exercises. Run it in both plain and JSON modes to cover both
	// branches of the counter/size-trusting walk.
	r_core_cmd0(r, "iV");
	r_core_cmd0(r, "iVj");

	// Also walk the broader info/resource paths that consume the same
	// file-derived counts, giving later harnesses still other angles.
	r_core_cmd0(r, "ir");
	r_core_cmd0(r, "iR");

	r_core_free(r);
	return 0;
}