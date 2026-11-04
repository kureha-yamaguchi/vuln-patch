#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: reach the ELF64 info/compiler extractor through the public open path.
// Anchor: reproduce the reference harness byte-to-API mapping exactly
// (o malloc://, io_write_at, oba 0, ia) so the recorded PoC remains a valid
// seed. Explore: force an ELFCLASS64 ident so the 64-bit twin of the compiler
// extraction runs, and additionally drive the parsed state through
// r_core_bin_rebase (a route-in that re-enters r_bin_object_set_items and
// cp->info), a public function not exercised by the accepted harnesses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// carve a small control prefix, then treat the rest as the ELF payload.
	// keep per-input work cheap.
	if (size < 1) {
		return 0;
	}

	// Build an in-memory copy we can mutate: splice fixed ELF64 ident bytes so
	// the fuzzer starts inside the ELFCLASS64 dialect. The fuzzer's mutations
	// of the PoC still drive e_shoff/e_shnum and section sh_offset/sh_size,
	// which are what control the out-of-bounds comment-section write.
	uint8_t *buf = (uint8_t *) malloc (size);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, size);

	// First control byte decides whether we coerce the header into an ELF64
	// shape. We only overwrite the e_ident identification bytes and the class
	// field, leaving every size/offset field free for the fuzzer to mutate so
	// the controlling values are given the whole range (never clamped).
	bool coerce64 = (buf[0] & 1) != 0;
	if (coerce64 && size >= 20) {
		buf[0] = 0x7f;
		buf[1] = 'E';
		buf[2] = 'L';
		buf[3] = 'F';
		buf[4] = 2; // EI_CLASS = ELFCLASS64
		// leave EI_DATA (buf[5]) and the rest to the fuzzer / PoC so both
		// endian branches are reachable.
	}

	RCore *r = r_core_new ();
	if (!r) {
		free (buf);
		return 0;
	}

	// --- ANCHOR: exact reference byte-to-API mapping ---
	r_core_cmdf (r, "o malloc://%d", (int) size);
	r_io_write_at (r->io, 0, buf, size);

	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	// --- EXPLORE: new route into the same region ---
	// r_core_bin_rebase() calls r_bin_object_set_items() again, which re-runs
	// cp->info() (the 64-bit info extractor) against the already-parsed buffer.
	// This is a route no accepted harness takes, and it re-drives the same
	// trust-the-section-extent assumption through a different entry point.
	// Vary the rebase base address from remaining fuzz bytes so section
	// offset arithmetic shifts.
	ut64 rebase = 0;
	if (size >= 8) {
		memcpy (&rebase, buf + (size - 8), sizeof (rebase));
	}
	r_core_bin_rebase (r, rebase);

	// Also re-list bins to touch the info path once more after rebase.
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	free (buf);
	return 0;
}