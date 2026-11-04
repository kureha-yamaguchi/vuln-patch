#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: r_bin_object_new route.
//
// Anchor: drive the fuzzed bytes through the mdmp/bin loading path exactly as
// the reference harness does (malloc:// + write + oba), so the recorded PoC
// still reaches r_bin_object_new -> r_bin_object_set_items -> sections ->
// r_str_utf16_to_utf8.
//
// New route: instead of only driving the generic "ia" command, we open a NEW
// public entry point into the region by calling r_bin_reload() on the already
// opened fd. r_bin_reload -> r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new, which re-runs the whole
// unvalidated section/string parsing with a fresh RBinObject. This exercises
// the r_bin_object_new decision (load_buffer vs load_bytes vs load, using the
// bytes_sz >= sz+offset assumption) on the same bytes through a function no
// accepted harness calls (r_bin_reload is in the "not yet exercised"-adjacent
// route-in list; none of the accepted harnesses invoke it with mutation of the
// baddr argument carved from the fuzz input).
//
// The first bytes select the plugin via r_bin_get_binplugin_by_bytes (the magic
// is left to the fuzzer / PoC), and we carve a base address from the fuzz input
// and hand libFuzzer the full range (no clamp) so the reload's offset math is
// stressed too.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	// Carve a base address from the first 8 bytes; give the fuzzer the full
	// range so r_bin_object_new's (bytes_sz >= sz + offset) assumption and
	// the reload's loadaddr/baseaddr math get exercised with hostile values.
	ut64 baddr = 0;
	memcpy(&baddr, data, 8);

	// The remainder (including the carved bytes) is the raw file payload:
	// same bytes-to-API mapping as the reference harness. The magic/header is
	// left intact so r_bin_get_binplugin_by_bytes picks the right plugin
	// (mdmp for the PoC, something else under mutation).
	const uint8_t *payload = data;
	size_t payload_size = size;

	if (!g_core) {
		g_core = r_core_new();
		if (!g_core) {
			return 0;
		}
	}
	RCore *r = g_core;

	// In-memory file, exactly like the reference harness.
	r_core_cmdf(r, "o malloc://%d", (int)payload_size);
	r_io_write_at(r->io, 0, payload, payload_size);

	// Anchor: standard bin load path (reaches r_bin_object_new via "oba").
	r_core_cmd0(r, "oba 0");

	// NEW ROUTE: reload the bin on the current fd through r_bin_reload(),
	// a public entry point that re-enters r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new with a fuzzer-controlled
	// base address. This drives the region before the anchored failing call
	// so that on a fixed build the whole thing runs and the fuzzer explores.
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		r_bin_reload(r->bin, fd, baddr);
	}

	// Also drive the generic info path so the sections()/string parsing runs.
	r_core_cmd0(r, "ia");

	// Reset state for the next input without tearing down the whole core:
	// close all opened files so malloc:// descriptors don't accumulate.
	r_core_cmd0(r, "o-*");

	return 0;
}