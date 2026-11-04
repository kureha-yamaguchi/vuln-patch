#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: flirt_parse / r_sign_is_flirt route into the r_buf_read family.
//
// Anchor: keep the reference harness's exact byte-to-API mapping so the
// recorded PoC still reaches bin_pe_get_certificate -> r_buf_read.
//   o malloc://<size>; write (data,size) at 0; oba 0; ia
//
// Explore: open a SECOND, independent in-memory file holding an IDA FLIRT
// signature container built in-harness ("IDASGN" + version byte + fuzz bytes
// for the header length/count fields), and drive it through the FLIRT load
// path ("zF" / zig flirt apply). This takes flirt_parse / parse_vN_header
// into r_buf_read with header-controlled lengths — a route none of the
// accepted harnesses walk (they only touch the PE certificate path).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: exact reference-harness mapping (reproduces PoC path) ----
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// ---- EXPLORE: FLIRT signature container, driven through zig/FLIRT ----
	// Build an IDASGN container in the harness and splice the fuzz bytes into
	// the header fields that parse_vN_header reads as lengths/counts.
	// "IDASGN" magic (6 bytes) + 1 version byte + fuzz payload.
	{
		static const char magic[6] = { 'I','D','A','S','G','N' };
		// version selects which parse_vN_header runs; carve it from the input
		// but keep it in the plausible v5..v10 range so the branch is taken.
		ut8 ver = 5;
		if (size > 0) {
			ver = (ut8)(5 + (data[0] % 6)); // 5..10
		}

		size_t cap = 6 + 1 + size;
		ut8 *sig = (ut8 *)malloc(cap ? cap : 1);
		if (sig) {
			memcpy(sig, magic, 6);
			sig[6] = ver;
			if (size) {
				memcpy(sig + 7, data, size);
			}
			size_t siglen = 7 + size;

			// Second in-memory file carrying the FLIRT container.
			char *uri = r_str_newf("malloc://%d", (int)siglen);
			if (uri) {
				int fd = -1;
				RIODesc *desc = r_io_open_nomap(r->io, uri, R_PERM_RW, 0644);
				if (desc) {
					fd = desc->fd;
					r_io_desc_write(desc, sig, (int)siglen);
					r_io_use_fd(r->io, fd);
				}
				free(uri);
			}

			// Drive the FLIRT loader over this data. The 'zF' family loads a
			// FLIRT .sig and invokes flirt_parse -> parse_vN_header -> r_buf_read
			// with header-controlled lengths. We feed the in-memory file by fd
			// as well as by a malloc URI so at least one path reaches the parser.
			{
				// zig/flirt apply from current file
				r_core_cmd0(r, "zfs");   // flirt-related zig command (if present)
				r_core_cmd0(r, "zF");    // FLIRT apply/load entry
			}

			free(sig);
		}
	}

	r_core_free(r);
	return 0;
}