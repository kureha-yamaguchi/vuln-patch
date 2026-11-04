#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: r_sign_is_flirt — a sibling r_buf_read caller.
//
// Primary route (anchor): keep the reference harness byte-to-API mapping so the
// recorded PoC still reaches the PE certificate crash site exactly as before.
// New route (explored BEFORE the anchor, so it actually runs on the fixed build):
// construct an IDASGN FLIRT container in-memory, feed it to r_sign_is_flirt and
// then to the FLIRT loader via "zfs"/"zf" style commands so that r_buf_read is
// reached through the anal/flirt.c path — a caller family the PoC harness never
// exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- NEW ROUTE: drive the fuzzed bytes through the FLIRT path first. ----
	// Build an IDASGN container in a fresh RBuffer and call the public
	// r_sign_is_flirt entry point (a distinct r_buf_read caller).
	// Header layout the parser expects: "IDASGN" magic (6 bytes) + version byte,
	// then the rest of the fuzzer-owned header. We splice fuzz bytes into the
	// version field and the trailing header so libFuzzer starts inside the
	// right dialect instead of discovering it from the PoC.
	{
		size_t hdrlen = size;
		ut8 *hdr = (ut8 *)malloc (hdrlen + 7);
		if (hdr) {
			memcpy (hdr, "IDASGN", 6);
			// version byte carved from the fuzz input (full range, not clamped)
			hdr[6] = (size > 0) ? data[0] : 0;
			if (size > 1) {
				memcpy (hdr + 7, data + 1, size - 1);
			}
			RBuffer *fbuf = r_buf_new_with_bytes (hdr, (ut64)(hdrlen + 7));
			if (fbuf) {
				// r_sign_is_flirt reads magic + version via r_buf_read.
				(void) r_sign_is_flirt (fbuf);
				r_buf_free (fbuf);
			}
			free (hdr);
		}
	}

	// Also exercise the full FLIRT load path (flirt_parse -> parse_*_header ->
	// r_buf_read) through a real file so size-driven header reads run.
	{
		ut8 *sig = (ut8 *)malloc (size + 7);
		if (sig) {
			memcpy (sig, "IDASGN", 6);
			sig[6] = (size > 0) ? data[0] : 0;
			if (size > 1) {
				memcpy (sig + 7, data + 1, size - 1);
			}
			char *uri = r_str_newf ("malloc://%d", (int)(size + 7));
			if (uri) {
				RIODesc *desc = r_io_open_nomap (r->io, uri, R_PERM_RW, 0644);
				if (desc) {
					r_io_desc_write (desc, sig, (int)(size + 7));
					r_io_use_fd (r->io, desc->fd);
					// Load FLIRT signatures from the current io buffer; this
					// drives flirt_parse / parse_*_header, each of which calls
					// r_buf_read with header-controlled sizes.
					r_core_cmd0 (r, "zfs");
				}
				free (uri);
			}
			free (sig);
		}
	}

	// ---- ANCHOR: exact reference harness byte-to-API mapping for the PoC. ----
	// This must come last so the PoC still hits the PE certificate crash on the
	// vulnerable build, and the new routes above are fully exercised on a fixed
	// build.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}