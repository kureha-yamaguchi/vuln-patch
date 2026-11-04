#include <stdio.h>
#include <r_core.h>

// H2: r_str_utf16_to_utf8 (libr/util/str.c)
//
// Root cause: r_str_utf16_to_utf8 trusts len_src (and the src pointer) to
// describe in-bounds data; it reads *in up to inend = src + len_src/2 and
// dereferences the surrogate successor without re-checking src validity.
// Whenever a caller hands it a length larger than the backing allocation,
// it overreads.
//
// The PoC reaches it via the MDMP sections() path; this harness keeps that
// anchor (feed the raw bytes into a malloc:// backed RBin load, exactly the
// bytes-to-API mapping of the reference harness) so the recorded PoC remains
// a valid seed and libFuzzer can mutate the MDMP directory/stream fields that
// drive the len_src/src computation.
//
// It then EXPLORES the root cause directly: it also calls the public
// r_str_utf16_to_utf8 API itself with fuzzer-owned len_src / len_dst against
// a SHORT allocation, giving libFuzzer the whole length range (no clamping)
// so it can violate the "len_src bounds src" assumption independently of any
// one plugin's RVA arithmetic. That is the "any caller passing a len that
// exceeds the allocation" variant named in the brief.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}
	if (size < 8) {
		return 0;
	}

	// --- Part A: direct interrogation of the crash frame itself. ---------
	// Carve the two length fields that the root-cause statement identifies as
	// the controlling values (len_src and len_dst). Give the fuzzer the full
	// range by using the raw carved bytes; the src buffer is deliberately
	// short so that an oversized len_src overreads it (same assumption the
	// MDMP sections() site violates with an unchecked in-file length).
	{
		int len_src = (int) ((ut32) data[0] | ((ut32) data[1] << 8)
			| ((ut32) data[2] << 16) | ((ut32) data[3] << 24));
		int len_dst = (int) ((ut32) data[4] | ((ut32) data[5] << 8)
			| ((ut32) data[6] << 16) | ((ut32) data[7] << 24));
		int little_endian = (size & 1);

		const uint8_t *payload = data + 8;
		size_t payload_sz = size - 8;

		// Back the src pointer with a small heap allocation sized to the
		// payload, so the sanitizer has a real allocation boundary to catch
		// an out-of-bounds read driven by len_src.
		ut8 *src = (ut8 *) malloc (payload_sz ? payload_sz : 1);
		if (src) {
			if (payload_sz) {
				memcpy (src, payload, payload_sz);
			}
			// Output buffer sized to a fuzzer-controlled len_dst, but keep a
			// real allocation so bogus len_dst doesn't fault on dst write.
			int out_cap = (len_dst > 0 && len_dst < (1 << 20)) ? len_dst : 64;
			ut8 *dst = (ut8 *) malloc (out_cap ? out_cap : 1);
			if (dst) {
				// Pass fuzzer-owned len_src / len_dst verbatim (unclamped)
				// against the short src allocation: exactly the condition
				// under which the helper overreads.
				(void) r_str_utf16_to_utf8 (dst, len_dst, src, len_src,
					little_endian);
				free (dst);
			}
			free (src);
		}
	}

	// --- Part B: the live MDMP route (anchor for the recorded PoC). -------
	// Same bytes-to-API mapping as the reference harness: load the raw fuzz
	// bytes into an in-memory buffer and drive the bin loader, which runs the
	// minidump plugin's sections() -> r_str_utf16_to_utf8 path.
	{
		char cmd[128];
		snprintf (cmd, sizeof (cmd), "o malloc://%u", (unsigned) size);
		r_core_cmd0 (core, cmd);
		r_io_write_at (core->io, 0, data, size);

		// Trigger bin parsing + section population (the crash path).
		r_core_cmd0 (core, "oba 0");
		r_core_cmd0 (core, "ia");

		// Clean up the opened file so state does not accumulate across inputs.
		r_core_cmd0 (core, "o--");
	}

	return 0;
}