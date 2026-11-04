#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: r_bin_object_new (libr/bin/obj.c)
// Route: public r_bin_load_io / r_bin_reload on an already-open RIO fd ->
//        r_bin_file_new_from_bytes -> r_bin_object_new with a buffer whose
//        plugin has load_buffer; mutated container selects different plugins.
//
// We keep the reference harness's byte-to-API mapping intact for the PoC:
//   - open malloc:// of exactly `size` bytes
//   - write the raw bytes at offset 0
// then diverge: instead of the "oba 0" command path, we drive the RBin loader
// directly through the public r_bin_load_io / r_bin_reload entry points, feeding
// a fuzzer-controlled baseaddr/loadaddr/offset so the (sz + offset) assumption
// in r_bin_object_new sees values across the whole range, not clamped safe ones.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Carve controlling fields from the first bytes; keep the rest as payload.
	// These feed the baseaddr/loadaddr/offset that r_bin_object_new uses in the
	// (bytes_sz >= sz + offset) decision between load_buffer and load_bytes.
	ut64 baseaddr = 0;
	ut64 loadaddr = 0;
	ut64 offset   = 0;

	// Use a few bytes to vary the controlling values without consuming the main
	// payload that must stay byte-identical to the PoC at offset 0 in RIO.
	// We derive them from bytes but still write the WHOLE buffer unmodified.
	if (size >= 3) {
		baseaddr = (ut64)data[0] << ((data[1] & 7) * 4);
		loadaddr = (ut64)data[1] << ((data[2] & 7) * 4);
		offset   = (ut64)data[2];
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: malloc:// file of `size` bytes,
	// raw bytes written at offset 0 (no prefix, no re-encode).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, (const ut8 *)data, (int)size);

	int fd = r_io_fd_get_current(r->io);
	if (fd < 0) {
		// Fallback to the reference anchor path if no fd is available.
		r_core_cmd0(r, "oba 0");
		r_core_free(r);
		return 0;
	}

	// NEW ROUTE: public RBin loader entry points not used by any accepted harness.
	// r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new.
	// We drive fuzzer-controlled baseaddr/loadaddr/offset so the plugin selection
	// and the (bytes_sz >= sz + offset) check in r_bin_object_new are exercised
	// across the whole value range.
	r_bin_load_io(r->bin, fd, baseaddr, loadaddr, 0, offset, NULL);

	// Second public entry point into the same region: r_bin_reload re-runs the
	// whole load_io -> object_new -> object_set_items -> sections() chain on the
	// already-open fd with a different baseaddr, re-entrant use the fix may not
	// have audited.
	r_bin_reload(r->bin, fd, baseaddr ^ 0x1000);

	// Also anchor on the reference command so the recorded PoC still reaches the
	// known crash site through the normal command dispatcher on the vulnerable
	// build, keeping the PoC a valid seed.
	r_core_cmd0(r, "oba 0");

	r_core_free(r);
	return 0;
}