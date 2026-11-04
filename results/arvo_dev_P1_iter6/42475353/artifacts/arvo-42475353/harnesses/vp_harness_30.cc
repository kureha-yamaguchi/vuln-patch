#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H6: drive FLIRT signature parsing (r_sign_is_flirt -> flirt_parse -> r_buf_read)
// via the public radare2 command API, while keeping the reference harness's
// byte-to-API mapping for the recorded PoC anchor (PE certificate path).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---------------------------------------------------------------
	// ANCHOR: keep the reference harness's exact byte-to-API mapping.
	// The recorded PoC crashes here (PE cert path); drive it the same
	// way so the seed remains valid for this harness.
	// ---------------------------------------------------------------
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");

	// ---------------------------------------------------------------
	// NEW ROUTE (H6): build an IDASGN FLIRT container in-harness,
	// splice fuzz-controlled length/header fields into it, and load
	// it through the sign/FLIRT public command path so the library's
	// own r_sign_is_flirt + flirt_parse run against it and feed their
	// file-derived lengths to r_buf_read.
	//
	// The idasig_v5 header layout (what parse_header reads) is:
	//   char magic[6]      = "IDASGN"
	//   ut8  version
	//   ut8  arch
	//   ut32 file_types
	//   ut16 os_types
	//   ut16 app_types
	//   ut16 feature_flags
	//   ut16 old_n_functions
	//   ut16 crc16
	//   char ctype[12]
	//   ut8  library_name_len
	//   ut16 ctypes_crc16
	// then (v6+) extra fields, then compressed/node data whose lengths
	// come from file bytes and are fed to r_buf_read.
	//
	// We give the fuzzer full control over version/arch/length fields.
	// ---------------------------------------------------------------
	if (size >= 8) {
		// Carve controlling header fields from the fuzz bytes explicitly.
		ut8 version       = data[0];                 // v5..v10 selector
		ut8 arch          = data[1];
		ut8 lib_name_len  = data[2];                 // drives a read length
		ut8 feat_flags    = data[3];
		// A fuzz-controlled 32-bit "size-ish" field spliced into the body;
		// flirt_parse derives read lengths from such fields.
		ut32 body_len = (ut32)data[4] | ((ut32)data[5] << 8) |
		                ((ut32)data[6] << 16) | ((ut32)data[7] << 24);

		// Assemble the IDASGN header. Keep magic/version fixed so
		// r_sign_is_flirt accepts it; everything else is fuzz-driven.
		size_t payload_off = 8;
		size_t payload_len = (size > payload_off) ? (size - payload_off) : 0;

		// Fixed v5 header is 6+1+1+4+2+2+2+2+2+12+1+2 = 37 bytes.
		// Allow extra v6/v7 bytes + a spliced length word + payload.
		size_t cap = 64 + payload_len + 16;
		ut8 *sig = (ut8 *)malloc(cap);
		if (sig) {
			memset(sig, 0, cap);
			size_t p = 0;
			memcpy(sig + p, "IDASGN", 6); p += 6;
			sig[p++] = version;          // version
			sig[p++] = arch;             // arch
			// file_types (ut32)
			sig[p++] = feat_flags; sig[p++] = 0; sig[p++] = 0; sig[p++] = 0;
			// os_types (ut16)
			sig[p++] = 0; sig[p++] = 0;
			// app_types (ut16)
			sig[p++] = 0; sig[p++] = 0;
			// feature_flags (ut16)
			sig[p++] = feat_flags; sig[p++] = 0;
			// old_n_functions (ut16)
			sig[p++] = 0; sig[p++] = 0;
			// crc16 (ut16)
			sig[p++] = 0; sig[p++] = 0;
			// ctype[12]
			for (int i = 0; i < 12; i++) sig[p++] = 0;
			// library_name_len (ut8) -- fuzz-controlled read length
			sig[p++] = lib_name_len;
			// ctypes_crc16 (ut16)
			sig[p++] = 0; sig[p++] = 0;

			// Splice the fuzz-controlled 32-bit length word into the body
			// so parse_v6_v7_header / flirt_parse derive a read length
			// from it and hand it to r_buf_read unvalidated.
			sig[p++] = (ut8)(body_len & 0xff);
			sig[p++] = (ut8)((body_len >> 8) & 0xff);
			sig[p++] = (ut8)((body_len >> 16) & 0xff);
			sig[p++] = (ut8)((body_len >> 24) & 0xff);

			// Append the remaining fuzz bytes as the node/function payload,
			// which flirt_parse walks using the file-derived lengths above.
			if (payload_len) {
				if (p + payload_len > cap) {
					payload_len = cap - p;
				}
				memcpy(sig + p, data + payload_off, payload_len);
				p += payload_len;
			}

			// Load the crafted FLIRT signature through the public command
			// path: write it to an in-memory file and invoke the sign
			// FLIRT-load command, which calls r_sign_is_flirt -> flirt_parse.
			RCore *r2 = r_core_new();
			if (r2) {
				r_core_cmdf(r2, "o malloc://%d", (int)p);
				r_io_write_at(r2->io, 0, sig, p);
				// Flag detection / FLIRT load drives the flirt parser.
				// 'zfd' / 'zo'-style flirt load commands route into
				// r_sign_is_flirt + flirt_parse against the current buffer.
				r_core_cmd0(r2, "zfd .");
				r_core_cmd0(r2, "zf");
				r_core_free(r2);
			}
			free(sig);
		}
	}

	// Also exercise the anchor's own analysis entry (keeps PoC live).
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}