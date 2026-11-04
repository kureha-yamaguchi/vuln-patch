#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

// H6: reach r_bin_load_io2 through cmd_search_bin, a second caller of
// r_bin_load_io2 (via the '/' search-over-binary command family) that the
// mdmp fix likely did not audit. We keep the reference harness's exact
// byte-to-API mapping for the PoC (malloc://, io_write_at, "oba 0") so the
// recorded mdmp PoC remains a valid seed, then diverge by driving the same
// parsed/mapped bytes through the search command path, which re-enters
// r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
// r_bin_object_set_items -> sections -> r_str_utf16_to_utf8.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1 << 20)) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: open an in-memory file sized to
	// the fuzz input and splice the fuzz bytes into it verbatim (no prefix,
	// no re-encoding). This is what makes the recorded PoC a valid seed.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: load bin from the already-open fd exactly as the reference
	// harness does. On the vulnerable build this already walks the mdmp
	// sections() -> r_str_utf16_to_utf8 route.
	r_core_cmd0(r, "oba 0");

	// EXPLORE (the point of H6): drive the SAME mapped bytes through the
	// search-command family, which reaches cmd_search_bin -> r_bin_load_io2
	// -> r_bin_file_new_from_bytes and re-parses the mdmp streams via a
	// different command path than the initial file load. These commands
	// trigger the "search for a magic / binheader in the mapped region"
	// behaviour that calls r_bin_load_io2 on the found interval.
	//
	// We carve one control byte from the fuzz input to vary which search
	// subcommand is exercised, and give the fuzzer the whole range of the
	// remaining bytes as the search needle so it can steer the interval
	// that cmd_search_bin feeds into r_bin_load_io2. We do NOT clamp any of
	// these to "safe" values.
	unsigned char sel = data[0];

	// Reconfigure search range to cover the full mapped buffer so the
	// search command actually scans the mdmp bytes and may map sub-ranges.
	r_core_cmd0(r, "e search.in=raw");
	r_core_cmd0(r, "e search.from=0");
	r_core_cmdf(r, "e search.to=%d", (int)size);

	switch (sel & 7) {
	case 0:
		// Magic search: scans for known bin magics and loads found ones,
		// routing through cmd_search_bin -> r_bin_load_io2.
		r_core_cmd0(r, "/m");
		break;
	case 1:
		// Magic search at current block.
		r_core_cmd0(r, "/m ");
		break;
	case 2:
		// Search for headers / binary structures.
		r_core_cmd0(r, "/c");
		break;
	case 3: {
		// Keyword search using fuzz-controlled needle bytes carved from
		// the remainder of the input (hex form), which exercises the
		// hit-handling path that shares the "length field past buffer"
		// family of assumptions.
		char hexbuf[64];
		size_t n = 0;
		for (size_t i = 1; i < size && n + 2 < sizeof(hexbuf) - 1 && n < 16; i++) {
			static const char *hx = "0123456789abcdef";
			hexbuf[n++] = hx[(data[i] >> 4) & 0xf];
			hexbuf[n++] = hx[data[i] & 0xf];
		}
		hexbuf[n] = 0;
		if (n) {
			r_core_cmdf(r, "/x %s", hexbuf);
		} else {
			r_core_cmd0(r, "/m");
		}
		break;
	}
	case 4:
		// Re-trigger the bin-load after a seek so the search path and
		// re-parse see a different interval start.
		r_core_cmd0(r, "s 0");
		r_core_cmd0(r, "/m");
		break;
	case 5:
		// Combined: magic search then explicit reload of current fd,
		// another r_bin_load_io caller in the region.
		r_core_cmd0(r, "/m");
		r_core_cmd0(r, "ob");
		break;
	case 6:
		// Search then list bin files (dispatches field-reading callbacks).
		r_core_cmd0(r, "/m");
		r_core_cmd0(r, "oba 0");
		break;
	default:
		r_core_cmd0(r, "/m");
		break;
	}

	r_core_free(r);
	return 0;
}