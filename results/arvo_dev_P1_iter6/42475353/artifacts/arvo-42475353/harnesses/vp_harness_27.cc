#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 route exploration: open the raw PoC bytes exactly as the reference
// harness does (malloc:// + write_at + oba 0 + ia) so the recorded PoC
// still reaches bin_pe_get_certificate -> r_buf_read, then ALSO splice a
// DEX container built in-harness and drive r_bin_dex_new_buf via the
// public bin-open path (r_bin_open / cmd "o") so that file-controlled
// strings_size / data_size header fields reach the same r_buf_read class
// of trusted-length read.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: exactly the reference harness byte-to-API mapping ---
	// This is what makes the recorded PoC a valid seed and reproduces
	// the known PE certificate negative-size read.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// --- EXPLORE: build a DEX container in-harness, splice fuzz bytes
	// into the header size/offset fields, and open it through a DIFFERENT
	// public entry point (r_bin_open) so load_buffer -> r_bin_dex_new_buf
	// parses the file-controlled strings_size / data_size fields. ---
	// DEX header is 112 bytes; magic "dex\n035\0".
	{
		const size_t DEX_HDR = 112;
		unsigned char dex[DEX_HDR];
		memset(dex, 0, sizeof(dex));
		// magic
		dex[0] = 'd'; dex[1] = 'e'; dex[2] = 'x'; dex[3] = '\n';
		dex[4] = '0'; dex[5] = '3'; dex[6] = '5'; dex[7] = '\0';

		// Overlay fuzz bytes into the header fields that matter.
		// Fields live at fixed offsets after magic(8)+checksum(4)+sig(20):
		//   offset 32: size
		//   offset 36: header_size
		//   offset 40: endian
		//   offset 44: linksection_size
		//   offset 48: linksection_offset
		//   offset 52: map_offset
		//   offset 56: strings_size    <-- file-controlled read count
		//   offset 60: strings_offset  <-- file-controlled read offset
		//   offset 64: types_size
		//   ...
		//   offset 104: data_size
		//   offset 108: data_offset
		// Give the fuzzer the whole range for these: copy raw fuzz bytes
		// starting at offset 32 of the dex header from the input payload.
		if (size > 0) {
			size_t copy = size;
			if (copy > DEX_HDR - 32) {
				copy = DEX_HDR - 32;
			}
			memcpy(dex + 32, data, copy);
		}

		// Append any leftover fuzz bytes as DEX body so offsets can point
		// into real buffer content.
		size_t body = size;
		size_t total = DEX_HDR + body;
		unsigned char *blob = (unsigned char *)malloc(total ? total : 1);
		if (blob) {
			memcpy(blob, dex, DEX_HDR);
			if (body) {
				memcpy(blob + DEX_HDR, data, body);
			}

			// Open a fresh malloc:// buffer, write the DEX blob, and open
			// it as a bin via r_bin_open (a public entry point NOT used by
			// the accepted harnesses for this route).
			RIODesc *desc = r_io_open(r->io, "malloc://1", R_PERM_RW, 0644);
			if (desc) {
				r_io_write_at(r->io, 0, blob, total);
				RBinOptions opt;
				r_bin_options_init(&opt, desc->fd, 0, 0, 0);
				opt.sz = total;
				r_bin_open_io(r->bin, &opt);
				// Also drive analysis over the newly parsed object.
				r_core_cmd0(r, "ia");
				r_io_desc_close(desc);
			}
			free(blob);
		}
	}

	r_core_free(r);
	return 0;
}