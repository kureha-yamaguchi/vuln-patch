#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

// Build a FLIRT (IDA .sig) container around fuzz bytes so the loader takes the
// flirt_parse / parse_v*_header branch, each of which calls r_buf_read with a
// length derived from attacker-controlled header fields (sibling H3 route).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: reproduce the reference harness's exact byte->API mapping ----
	// This is what makes the recorded PoC a valid seed: the PE SECURITY
	// data-directory path (bin_pe_get_certificate -> r_buf_read) fires here.
	try {
		r_core_cmdf (r, "o malloc://%d", (int)size);
		r_io_write_at (r->io, 0, data, size);
		r_core_cmd0 (r, "oba 0");
		r_core_cmd0 (r, "ia");
	} catch (...) {
		r_core_free (r);
		return 0;
	}

	// ---- EXPLORE: drive the SAME bytes through the FLIRT r_buf_read callers ----
	// Construct an IDASGN container: magic "IDASGN" + version byte selecting
	// the v5/v6-v7/v8-v9/v10 header parser, then splice fuzz bytes into the
	// header fields that become r_buf_read lengths.
	if (size >= 1) {
		// version byte carved from the fuzz input so libFuzzer explores all
		// header-parser variants (5..10 are the interesting ones).
		ut8 ver = (ut8)((data[0] % 6) + 5); // 5..10

		size_t cap = size + 64;
		ut8 *sig = (ut8 *)malloc (cap);
		if (sig) {
			size_t p = 0;
			// IDASGN magic
			const char magic[] = "IDASGN";
			memcpy (sig + p, magic, 6);
			p += 6;
			sig[p++] = ver; // version selects the header parser

			// Fill the rest of the header + body straight from the fuzz bytes,
			// so the size/count fields the parsers read come directly from the
			// input and are given the full unclamped range.
			size_t rem = size;
			if (p + rem > cap) {
				rem = cap - p;
			}
			memcpy (sig + p, data, rem);
			p += rem;

			size_t total = p;

			char *uri = r_str_newf ("malloc://%u", (unsigned)total);
			if (uri) {
				try {
					RIODesc *desc = r_io_open_nomap (r->io, uri, R_PERM_RW, 0644);
					if (desc) {
						r_io_desc_write (desc, sig, (int)total);
					}
				} catch (...) {
					// swallow and continue to the direct-buffer route below
				}
				free (uri);
			}

			// Direct public FLIRT entry: r_sign_is_flirt gates flirt_parse and
			// is itself an r_buf_read caller. Feed it an in-memory RBuffer of
			// the crafted signature so parse_v*_header runs on fuzz-controlled
			// size fields without going through the IO layer.
			try {
				RBuffer *b = r_buf_new_with_bytes (sig, (ut64)total);
				if (b) {
					(void)r_sign_is_flirt (b);
					r_buf_free (b);
				}
			} catch (...) {
				// fall through
			}

			// Also exercise the analysis-side FLIRT load command, which reaches
			// flirt_parse through r_sign_load for the anal plugin path.
			try {
				r_core_cmd0 (r, "zfs");
			} catch (...) {
			}

			free (sig);
		}
	}

	r_core_free (r);
	return 0;
}