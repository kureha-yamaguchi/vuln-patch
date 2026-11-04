#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive the FLIRT (.sig) parse path into r_buf_read via parse_vN_header.
// Route-in: zignature FLIRT load commands (zo / zfd / zf) -> r_sign_flirt_load
//           -> flirt_parse -> parse_header / parse_v6_v7_header /
//              parse_v8_v9_header / parse_v10_header -> r_buf_read.
// We build the IDASGN magic + a fuzzer-chosen version byte in the harness so
// the library starts inside the right dialect; the remaining header length and
// count fields come straight from the fuzz bytes (unclamped), so an
// underflowable/oversized length can reach r_buf_read's signed len parameter.

static RCore *g_core;

static void ensure_init(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();
	if (!g_core) {
		return 0;
	}

	// ---- Route A: FLIRT signature path -----------------------------------
	// Construct an IDASGN container: 6-byte magic "IDASGN" followed by a
	// version byte carved from the fuzz input, then splice the fuzz bytes as
	// the header body so parse_vN_header reads header-controlled lengths.
	if (size >= 1) {
		// version selects which parse_vN_header runs (5..10 are meaningful).
		ut8 version = data[0];

		// Body = the remaining fuzz bytes. Keep them VERBATIM so the fuzzer
		// owns the length/count fields consumed by the chosen header parser.
		const uint8_t *body = data + 1;
		size_t body_len = size - 1;

		size_t sig_len = 6 /*magic*/ + 1 /*version*/ + body_len;
		ut8 *sig = (ut8 *)malloc(sig_len ? sig_len : 1);
		if (sig) {
			memcpy(sig, "IDASGN", 6);
			sig[6] = version;
			if (body_len) {
				memcpy(sig + 7, body, body_len);
			}

			char uri[64];
			snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)sig_len);

			// Open a fresh malloc:// file holding the FLIRT signature bytes.
			RCoreFile *cf = NULL;
			cf = r_core_file_open(g_core, uri, R_PERM_RW, 0);
			if (cf) {
				r_io_write_at(g_core->io, 0, sig, sig_len);

				// Drive the zignature FLIRT loader. "zfd" / "zf" open a FLIRT
				// signature from the current io; these are the public entry
				// points into r_sign_flirt_load -> flirt_parse that no
				// accepted harness exercises.  We feed a few FLIRT-flavoured
				// commands so the parser header chain runs against our bytes.
				r_core_cmd0(g_core, "zfd");
				r_core_cmd0(g_core, "zf");
				r_core_cmd0(g_core, "zo");
				r_core_cmd0(g_core, "zos");
			}
			free(sig);
		}
	}

	// ---- Route B: keep the PoC's byte-to-API mapping as the anchor --------
	// Same construction as the reference harness so the recorded PoC still
	// drives the PE certificate path; placed AFTER the FLIRT route so that on
	// a FIXED build the whole FLIRT exploration runs first.
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);
		RCoreFile *cf = r_core_file_open(g_core, uri, R_PERM_RW, 0);
		if (cf) {
			r_io_write_at(g_core->io, 0, data, size);
			r_core_cmd0(g_core, "oba 0");
			// Exercise the FLIRT loader against the same bytes too, so a
			// mutated PoC can flow into the signature parser.
			r_core_cmd0(g_core, "zfd");
		}
	}

	// Reset the core between inputs to avoid unbounded state growth while
	// keeping init cost amortised across runs.
	r_core_cmd0(g_core, "o--");

	return 0;
}