#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: drive a file-derived length into r_buf_read through a DIFFERENT caller
// than the PoC's PE SECURITY-directory path. The "zf"/flirt load path routes
// buffer bytes through r_sign_is_flirt -> parse_*_header -> r_buf_read, where
// header count/length fields are taken straight from the file and passed to
// r_buf_read as its len argument without the callee rejecting a bogus length.
//
// We anchor the recorded PoC exactly the way the reference harness does
// (o malloc:// + write + "oba 0" + "ia"), so the PE negative-size crash still
// reproduces on the vulnerable build. Around that anchor we open the new FLIRT
// route into r_buf_read, but we deliberately only drive the HEADER parse stage
// (short, header-sized FLIRT buffer) so the input does not reach the FLIRT
// tree build / node_free teardown that contains an unrelated UAF.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- NEW ROUTE FIRST: FLIRT header parse -> r_buf_read ----------------
	// Build a FLIRT ("IDASGN") container in-memory from the fuzz bytes so the
	// library takes the flirt branch. The v5 idasig header is a fixed-size
	// struct whose fields (version, feature flags, counts) are read via
	// r_buf_read; several of those read lengths are file-derived. We give the
	// fuzzer the whole header range so it can drive a bad length into
	// r_buf_read, while keeping the buffer small enough that only the header
	// stage runs (avoiding the tree teardown path).
	//
	// We only do this when the PoC-shaped PE path would NOT be taken, i.e.
	// the fuzzer has mutated the magic away from "MZ". This keeps the PoC
	// seed flowing straight to the PE anchor below and lets mutations explore
	// the FLIRT route.
	bool looks_like_mz = (size >= 2 && data[0] == 'M' && data[1] == 'Z');

	if (!looks_like_mz && size >= 16) {
		// IDA FLIRT magic is "IDASGN". Splice fuzz bytes into the header
		// fields that feed r_buf_read lengths, cap total size so we stay in
		// the header-parse stage.
		size_t cap = size;
		if (cap > 64) {
			cap = 64; // header-only: don't reach the pattern-tree parse/teardown
		}
		ut8 *sig = (ut8 *) malloc (cap);
		if (sig) {
			memcpy (sig, data, cap);
			// Force the FLIRT signature magic so the flirt check fires.
			static const char magic[6] = { 'I','D','A','S','G','N' };
			memcpy (sig, magic, 6 < cap ? 6 : cap);

			RBuffer *b = r_buf_new_with_bytes (sig, (ut64) cap);
			if (b) {
				// Public entry point into the region not used by other
				// harnesses: r_sign_is_flirt. This forwards file-derived
				// header fields into parse_*_header -> r_buf_read.
				(void) r_sign_is_flirt (b);
				r_buf_free (b);
			}
			free (sig);
		}
	}

	// ---- ANCHOR: reproduce the PoC's PE SECURITY-directory path ----------
	// Keep the reference harness byte-to-API mapping EXACTLY: raw bytes become
	// a malloc:// buffer, "oba 0" loads bin from the current fd, "ia" analyses.
	r_core_cmdf (r, "o malloc://%d", (int) size);
	r_io_write_at (r->io, 0, data, size);

	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}