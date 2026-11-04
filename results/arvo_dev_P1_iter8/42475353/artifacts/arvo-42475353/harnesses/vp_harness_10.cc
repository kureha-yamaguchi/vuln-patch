#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// r_sign_is_flirt is a public R_API in flirt.c but not declared in a
// convenient aggregate header here; declare it with C linkage so we call
// the real project symbol rather than re-implementing it.
extern "C" R_API int r_sign_is_flirt(RBuffer *buf);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Build a FLIRT container in the harness: fixed "IDASGN" magic plus a
	// version byte carved from the fuzz input, so r_sign_is_flirt takes the
	// real-signature branch and performs its r_buf_read calls. The remaining
	// fuzz bytes form the rest of the header, whose size fields drive the
	// deeper flirt_parse / parse_*_header r_buf_read calls (the unfixed
	// r_buf_read family this harness probes).
	//
	// Give the fuzzer the whole range for the version byte: do NOT clamp it
	// to a known-valid version. An out-of-range / inconsistent version is
	// exactly the kind of value that can make a size-driven read underflow.

	const uint8_t version = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	// magic(6) + version(1) + payload
	size_t buflen = 6 + 1 + payload_len;
	uint8_t *buf = (uint8_t *)malloc (buflen ? buflen : 1);
	if (!buf) {
		return 0;
	}
	memcpy (buf, "IDASGN", 6);
	buf[6] = version;
	if (payload_len) {
		memcpy (buf + 7, payload, payload_len);
	}

	// In-memory RBuffer owned by us, freed below.
	RBuffer *rb = r_buf_new_with_bytes (buf, (ut64)buflen);
	if (!rb) {
		free (buf);
		return 0;
	}

	// ROUTE: public FLIRT gate -> r_buf_read. This is the sibling entry
	// into the unfixed r_buf_read family that the PoC harness never touches.
	int ver = 0;
	int ver2 = 0;
	try {
		ver = r_sign_is_flirt (rb);

		// Idempotence oracle: r_sign_is_flirt must not mutate the buffer's
		// observable content in a way that changes its own verdict. Any
		// correct implementation returns the same version for the same
		// bytes on a repeated call. The function reads the header twice via
		// r_buf_read on a cursor; a second call re-reads from the start, so
		// a stable verdict is required of any correct implementation.
		ver2 = r_sign_is_flirt (rb);
		if (ver != ver2) {
			fprintf (stderr,
				"[oracle:flirt-idempotent] r_sign_is_flirt disagreed on repeat: %d vs %d\n",
				ver, ver2);
			std::abort ();
		}
	} catch (...) {
		r_buf_free (rb);
		free (buf);
		return 0;
	}

	r_buf_free (rb);

	// On a plausible FLIRT verdict, drive the same bytes deeper through the
	// public analysis path so that on a FIXED build (where any crash is gone)
	// the fuzzer continues exploring flirt_parse / parse_*_header, which are
	// the other r_buf_read callers listed for this region.
	if (ver > 0) {
		RCore *r = NULL;
		try {
			r = r_core_new ();
			if (r) {
				r_core_cmdf (r, "o malloc://%d", (int)buflen);
				r_io_write_at (r->io, 0, buf, buflen);
				// "zfs" / FLIRT load commands exercise the flirt parser;
				// use the signature-load command path.
				r_core_cmd0 (r, "zfs");
				r_core_cmd0 (r, "zf.");
			}
		} catch (...) {
			if (r) {
				r_core_free (r);
			}
			free (buf);
			return 0;
		}
		if (r) {
			r_core_free (r);
		}
	}

	free (buf);
	return 0;
}