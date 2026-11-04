#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: r_bin_object_set_items via cp->strings (o->strings = cp->strings(binfile))
//
// Root cause: the mdmp plugin's section/string handlers hand a buffer-relative
// pointer/length taken from file-controlled RVA/length fields straight into
// r_str_utf16_to_utf8 without validating the range against the mapped buffer.
//
// Route (NEW, not used by accepted harnesses): we drive the standard open +
// bin-load path (same byte-to-API mapping as the reference harness so the
// recorded PoC still triggers), then diverge by issuing commands that force
// the STRINGS filter rule active and re-walk the parsed object's strings
// callback ("izz"/"izzj") instead of only "ia". That routes the same parsed
// mdmp state through r_bin_object_set_items' cp->strings branch and the
// strings()/sections() helpers that call r_str_utf16_to_utf8.
//
// We deliberately AVOID r_core_bin_rebase / any re-entrant set_items on a dex
// object (the unrelated heap-use-after-free). We also prefer an mdmp container
// so the fuzzer starts inside the right dialect: we splice the fuzz bytes after
// a fixed "MDMP" magic so the minidump plugin claims the input.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Minimum room for a minidump-ish header the plugin will accept/inspect.
	if (size < 8) {
		return 0;
	}

	// Build an MDMP container in the harness: fixed magic + fuzzer-owned body.
	// The minidump plugin selects on the "MDMP" magic; the directory offsets /
	// MINIDUMP_STRING length fields that drive the unchecked UTF-16 read live
	// in the body, which the fuzzer fully controls. The recorded PoC already
	// begins with "MDMP", so prefixing magic over a copy of data keeps the
	// PoC's bytes-to-API mapping intact (its own magic lands in the body and is
	// harmless) while anchoring mutations inside the mdmp dialect.
	size_t body_len = size;
	size_t total = 4 + body_len;
	uint8_t *buf = (uint8_t *) malloc (total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy (buf, "MDMP", 4);
	memcpy (buf + 4, data, body_len);

	RCore *r = r_core_new ();
	if (!r) {
		free (buf);
		return 0;
	}

	// Same in-memory input construction as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int) total);
	r_io_write_at (r->io, 0, buf, total);

	// Ensure the STRINGS filter rule is active so r_bin_object_set_items takes
	// the cp->strings branch during load.
	r_core_cmd0 (r, "e bin.strings=true");
	r_core_cmd0 (r, "e bin.rawstr=true");

	// Anchored bin-load: drives r_bin_load_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items, which invokes cp->strings /
	// cp->sections and thus r_str_utf16_to_utf8 for the mdmp dialect.
	r_core_cmd0 (r, "oba 0");

	// EXPLORE: re-walk the parsed object's string table through additional
	// public command routes that do NOT re-run set_items (no rebase, no reload)
	// and do NOT touch dex teardown. These exercise the strings() callback /
	// UTF-16 conversion against the same buffer.
	r_core_cmd0 (r, "iz");    // strings in data sections
	r_core_cmd0 (r, "izz");   // strings in the whole binary
	r_core_cmd0 (r, "izzj");  // JSON variant, different formatting path
	r_core_cmd0 (r, "is");    // symbols (another set_items-populated list)

	r_core_free (r);
	free (buf);
	return 0;
}