#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 route: drive the DEX parser (r_bin_dex_new_buf) via the same public
// command path the reference harness uses (o malloc:// + oba 0), while
// keeping the PoC's byte-to-API mapping intact so the recorded PoC still
// reaches bin_pe_get_certificate through the PE plugin.
//
// The anchor: feed (data,size) to the malloc:// buffer exactly as the
// reference harness does, then "oba 0" which re-runs r_bin_open_io ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
// (plugin) -> bin_pe_init / r_bin_dex_new_buf.
//
// The exploration: in addition to the generic open, we also splice the
// fuzz bytes into a DEX container (dex\n magic + version + 112-byte
// header, with the file-controlled strings_size/strings_offset/data_size
// fields carved straight from the fuzz input) and open THAT through the
// same public API, so the fuzzer starts inside the DEX dialect and the
// r_bin_dex_new_buf read-length path is exercised.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: reproduce the reference harness mapping exactly ----
	// This is what makes the recorded PoC a valid seed: same buffer,
	// same bytes, same open commands.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);

	// ---- EXPLORATION: DEX container around the same fuzz bytes ----
	// Build a DEX header in-harness so the fuzzer lands inside
	// r_bin_dex_new_buf, whose strings_size/data_size fields are read
	// with r_buf_read_le32 and fed to calloc/read lengths unchecked.
	// Header is 112 bytes; we carve the critical size/offset fields
	// directly from the fuzz input (no clamping).
	{
		const size_t HDR = 112;
		size_t total = HDR + size;
		uint8_t *dex = (uint8_t *)malloc(total ? total : 1);
		if (dex) {
			memset(dex, 0, HDR);

			// magic: "dex\n035\0"
			dex[0] = 'd'; dex[1] = 'e'; dex[2] = 'x'; dex[3] = '\n';
			dex[4] = '0'; dex[5] = '3'; dex[6] = '5'; dex[7] = '\0';

			// signature (20 bytes at offset 12) left zero.
			// Layout from r_bin_dex_new_buf after the 8-byte magic:
			//   +8  checksum        (le32)
			//   +12 signature[20]
			//   +32 size            (le32)
			//   +36 header_size     (le32)
			//   +40 endian          (le32)
			//   +44 linksection_size(le32)
			//   +48 linksection_off (le32)
			//   +52 map_offset      (le32)
			//   +56 strings_size    (le32)   <-- file-controlled count
			//   +60 strings_offset  (le32)   <-- file-controlled offset
			//   +64 types_size      (le32)
			//   ...
			//   +104 data_size      (le32)
			//   +108 data_offset    (le32)

			// Helper to write le32.
			#define PUT32(off, val) do { \
				uint32_t _v = (uint32_t)(val); \
				dex[(off)+0] = (uint8_t)(_v & 0xff); \
				dex[(off)+1] = (uint8_t)((_v >> 8) & 0xff); \
				dex[(off)+2] = (uint8_t)((_v >> 16) & 0xff); \
				dex[(off)+3] = (uint8_t)((_v >> 24) & 0xff); \
			} while (0)

			// Carve controlling fields straight from fuzz bytes.
			// Pull up to 24 bytes for 6 le32 fields; whatever the
			// fuzzer gives is passed through unmodified.
			uint32_t f[6] = {0,0,0,0,0,0};
			for (int i = 0; i < 6; i++) {
				size_t base = (size_t)i * 4;
				uint32_t v = 0;
				for (int j = 0; j < 4; j++) {
					if (base + j < size) {
						v |= ((uint32_t)data[base + j]) << (8 * j);
					}
				}
				f[i] = v;
			}

			// strings_size / strings_offset: the read-length source.
			PUT32(56, f[0]);  // strings_size   (unclamped)
			PUT32(60, f[1]);  // strings_offset (unclamped)
			PUT32(64, f[2]);  // types_size
			PUT32(68, f[3]);  // types_offset
			PUT32(104, f[4]); // data_size
			PUT32(108, f[5]); // data_offset

			#undef PUT32

			// Append remaining fuzz payload after header.
			if (size) {
				memcpy(dex + HDR, data, size);
			}

			RCore *r2 = r_core_new();
			if (r2) {
				r_core_cmdf(r2, "o malloc://%d", (int)total);
				r_io_write_at(r2->io, 0, dex, total);
				r_core_cmd0(r2, "oba 0");
				r_core_cmd0(r2, "ia");
				r_core_free(r2);
			}
			free(dex);
		}
	}

	return 0;
}