#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3 route: drive the SAME underflow-prone helper r_buf_read through the
// FLIRT signature parser (flirt_parse -> parse_v6_v7_header / parse_v10_header),
// which no accepted harness exercises. The FLIRT header parsers call r_buf_read
// with sizes taken straight from the header, the identical "trust the size field"
// assumption as bin_pe_get_certificate. We reach the parser via the public
// sign-apply command path ("zfs <file>") instead of r_sign_is_flirt, and we also
// anchor the recorded PoC through the ordinary bin-load path so the seed still
// reproduces its state before we diverge.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static bool inited = false;
	(void)inited;

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- Anchor: feed the PoC bytes to the bin-load path exactly as the
	// reference harness does (same byte-to-API mapping, no prefix consumed). ---
	try {
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);
		r_core_cmd0(r, "oba 0");
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	// --- Explore: build a FLIRT container in-harness and drive it through the
	// signature-load command, which calls flirt_parse -> parse_v*_header ->
	// r_buf_read with header-derived lengths. We emit the fixed IDASGN magic and
	// a version byte, then splice the fuzz bytes into the header fields so the
	// fuzzer starts inside the FLIRT dialect. ---
	if (size >= 1) {
		// IDA signature magic is "IDASGN" followed by a version byte.
		// Carve a version in a range the parser recognises (5..10) from data[0].
		ut8 ver = (ut8)(5 + (data[0] % 6)); // 5..10

		// Assemble the FLIRT buffer: "IDASGN\x00" prefix is NOT used; the real
		// magic the loader checks is the "IDASGN" token. Build: magic + version
		// + remaining fuzz bytes spliced into the header region so the
		// header-size fields are attacker-controlled.
		size_t hdr_extra = size; // splice the whole payload as header/body
		size_t flen = 6 /*IDASGN*/ + 1 /*version*/ + hdr_extra;
		ut8 *fbuf = (ut8 *)malloc(flen + 1);
		if (fbuf) {
			memcpy(fbuf, "IDASGN", 6);
			fbuf[6] = ver;
			if (hdr_extra) {
				memcpy(fbuf + 7, data, hdr_extra);
			}

			// Open an in-memory IO descriptor and write the FLIRT bytes to it,
			// then apply the signature file by its malloc:// URI through the
			// public "zfs" command. This exercises flirt_parse without going
			// through r_sign_is_flirt first.
			char uri[64];
			snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)flen);

			try {
				RIODesc *desc = r_io_open_nomap(r->io, uri, R_PERM_RW, 0644);
				if (desc) {
					r_io_desc_write(desc, fbuf, (int)flen);
					// Build a command that loads the signature from this fd's
					// mapped data. "zfs" loads a FLIRT/zignature sig from file;
					// feed the malloc uri directly.
					char *cmd = r_str_newf("zfs %s", uri);
					if (cmd) {
						r_core_cmd0(r, cmd);
						free(cmd);
					}
					// Also try the sig-apply via the bin's current buffer: the
					// "zfd" / ".zfs*" variants route into the same parser.
					r_core_cmd0(r, ".zfs*");
				}
			} catch (...) {
				free(fbuf);
				r_core_free(r);
				return 0;
			}

			free(fbuf);
		}
	}

	r_core_free(r);
	return 0;
}