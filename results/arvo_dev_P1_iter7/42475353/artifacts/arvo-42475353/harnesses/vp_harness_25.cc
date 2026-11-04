#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: r_buf_read with a file-derived (attacker-chosen) length.
//
// Root cause under analysis: r_buf_read never validates that `len` is
// non-negative/sane before doing memset(buf + r, ..., len - r). The PoC
// reached it through the PE certificate path (bin_pe_get_certificate's
// `size - 8` underflow). This harness opens a DIFFERENT route into the
// same unhardened callee: the IDA FLIRT signature parser (flirt.c), whose
// parse_header / parse_v6_v7_header / flirt_parse read variable-length
// fields derived from the file header and forward them straight into
// r_buf_read. If the fix only hardened the PE caller (or only one caller),
// a bad length flowing into r_buf_read from the FLIRT path still faults.
//
// We build an IDASGN ('IDASGN' magic) container in-harness, place the fixed
// magic/version so the library takes the FLIRT branch, and splice the fuzz
// bytes into the header length/count fields that feed r_buf_read, so the
// fuzzer starts inside the right dialect.

static void ensure_init(void) {
	static int done = 0;
	if (!done) {
		done = 1;
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init ();

	// Keep per-input work bounded.
	if (size < 1) {
		return 0;
	}
	if (size > (1 << 20)) {
		size = (1 << 20);
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// ---- Route 1 (NEW): FLIRT signature parse path into r_buf_read ----
	//
	// Construct an IDASGN v5+ header. The FLIRT loader checks the magic
	// "IDASGN" and a version byte; parse_header then reads several
	// header-derived lengths (name length, feature lengths) and passes
	// them to r_buf_read as it walks the tree. We take the version and the
	// length-ish fields from the fuzz bytes so libFuzzer owns the numbers
	// that reach r_buf_read, and splice the remaining fuzz bytes as the
	// body the parser will try to read according to those lengths.

	{
		// idasig_v5 header layout (prefix): "IDASGN" + version byte + arch
		// byte + file_types(4) + os_types(2) + app_types(2) + feature(2) +
		// old_n_functions(2) + crc16(2) + ctype[12] + library_name_len(1)
		// + ctypes_crc16(2) ...
		// We don't need byte-perfect correctness; we need the magic + a
		// version the loader accepts and header length fields controlled by
		// the fuzzer so a bad length can underflow into r_buf_read.

		const uint8_t *p = data;
		size_t n = size;

		// Carve controlling fields from the first bytes.
		uint8_t version = (uint8_t)((p[0] % 10) + 5); // 5..14, exercises v5/v6-7/v8-9/v10 branches
		uint8_t arch = (n > 1) ? p[1] : 0;
		uint8_t libname_len = (n > 2) ? p[2] : 0; // length field feeding reads

		size_t hdr_cap = 64 + size;
		uint8_t *hdr = (uint8_t *)malloc (hdr_cap);
		if (hdr) {
			size_t o = 0;
			memcpy (hdr + o, "IDASGN", 6); o += 6;
			hdr[o++] = version;             // version
			hdr[o++] = arch;                // arch
			// file_types(4)
			hdr[o++] = (n > 3) ? p[3] : 0;
			hdr[o++] = (n > 4) ? p[4] : 0;
			hdr[o++] = (n > 5) ? p[5] : 0;
			hdr[o++] = (n > 6) ? p[6] : 0;
			// os_types(2)
			hdr[o++] = (n > 7) ? p[7] : 0;
			hdr[o++] = (n > 8) ? p[8] : 0;
			// app_types(2)
			hdr[o++] = (n > 9) ? p[9] : 0;
			hdr[o++] = (n > 10) ? p[10] : 0;
			// feature_flags(2) -- selects compression / tree parse paths
			hdr[o++] = (n > 11) ? p[11] : 0;
			hdr[o++] = (n > 12) ? p[12] : 0;
			// old_n_functions(2)
			hdr[o++] = (n > 13) ? p[13] : 0;
			hdr[o++] = (n > 14) ? p[14] : 0;
			// crc16(2)
			hdr[o++] = 0; hdr[o++] = 0;
			// ctype[12]
			for (int i = 0; i < 12; i++) {
				hdr[o++] = 0;
			}
			// library_name_len(1) -- this feeds a read length
			hdr[o++] = libname_len;
			// ctypes_crc16(2)
			hdr[o++] = 0; hdr[o++] = 0;

			// Append the remainder of the fuzz input as the body that the
			// tree walker will try to r_buf_read according to the above
			// length/count fields.
			size_t body_off = (n > 15) ? 15 : n;
			size_t body_len = n - body_off;
			if (o + body_len > hdr_cap) {
				body_len = hdr_cap - o;
			}
			if (body_len) {
				memcpy (hdr + o, p + body_off, body_len);
				o += body_len;
			}

			// Drive the real FLIRT loader via the public sign command.
			// Write the crafted FLIRT blob into an in-memory file and ask
			// radare to load it as a signature, which calls flirt_parse ->
			// parse_*_header -> read_byte -> r_buf_read.
			r_core_cmdf (core, "o malloc://%u", (unsigned)o);
			r_io_write_at (core->io, 0, hdr, o);
			// zfs <file> loads FLIRT sigs; zo/zfd variants also parse.
			// Use the generic load that routes through r_sign_is_flirt +
			// flirt_parse against the current io buffer.
			r_core_cmd0 (core, "zfd .");
			r_core_cmd0 (core, "zF .");
			r_core_cmd0 (core, "z/");

			free (hdr);
		}
	}

	// ---- Route 2: direct FLIRT detection on a raw RBuffer ----
	//
	// r_sign_is_flirt + flirt_parse are also reachable by feeding the raw
	// fuzz bytes (prefixed with the magic) through the buffer API, giving
	// the fuzzer a second way to vary the length fields that reach
	// r_buf_read without going through the io layer.
	{
		size_t cap = size + 8;
		uint8_t *raw = (uint8_t *)malloc (cap);
		if (raw) {
			memcpy (raw, "IDASGN", 6);
			raw[6] = (uint8_t)((data[0] % 10) + 5);
			memcpy (raw + 7, data, size);
			RBuffer *b = r_buf_new_with_bytes (raw, (ut64)(size + 7));
			if (b) {
				// r_sign_is_flirt consumes the header; a sibling consumer
				// of the same unhardened r_buf_read.
				(void)r_sign_is_flirt (b);
				r_buf_free (b);
			}
			free (raw);
		}
	}

	r_core_free (core);
	return 0;
}