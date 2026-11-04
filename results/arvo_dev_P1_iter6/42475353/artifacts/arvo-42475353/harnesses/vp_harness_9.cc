#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 route: drive the raw fuzz bytes (the recorded PoC) through the PE
// certificate path exactly as the reference harness does (so the PoC still
// reproduces), AND additionally splice the same bytes into a DEX container so
// the fuzzer explores r_bin_dex_new_buf's trusted size-field reads
// (strings_size / data_size feeding r_buf_read length computations).
//
// Byte-to-API mapping for the PoC is kept IDENTICAL to the reference harness:
//   o malloc://<size> ; write (data,size) at 0 ; oba 0 ; ia
// That keeps the recorded PoC a valid crashing seed. The DEX exploration is
// done as a SEPARATE, additional load in the same RCore so, on the fixed
// build where the PE crash is gone, the whole harness runs and the fuzzer
// drives mutated bytes into the DEX header-size path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: reproduce the recorded PoC exactly like the reference harness ----
	// This feeds (data,size) to the PE path verbatim (no re-encoding, no prefix).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// ---- EXPLORE: splice the same fuzz bytes into a DEX container (H5) ----
	// Build a minimal DEX file (>= 112-byte header) whose header size/offset
	// fields are carved directly from the fuzz bytes, giving libFuzzer the whole
	// range for strings_size / strings_offset / data_size (no clamping).
	//
	// DEX header layout (little-endian ut32 fields after magic+checksum+sig):
	//   [0..7]   magic "dex\n035\0"
	//   [8..11]  checksum
	//   [12..31] signature (20 bytes)
	//   [32]     size
	//   [36]     header_size
	//   [40]     endian
	//   [44]     linksection_size
	//   [48]     linksection_offset
	//   [52]     map_offset
	//   [56]     strings_size
	//   [60]     strings_offset
	//   [64]     types_size
	//   ... (rest up to 112)
	{
		const size_t DEX_HDR = 112;
		// total DEX buffer: header + remaining fuzz payload as "data"
		size_t payload = size;
		size_t total = DEX_HDR + payload;
		unsigned char *dex = (unsigned char *)calloc(1, total ? total : 1);
		if (dex) {
			// magic
			memcpy(dex, "dex\n035\0", 8);

			// Helper macro to store a ut32 little-endian at offset o from the
			// fuzz bytes (wrapping), so the fuzzer owns the size/offset fields.
			#define FUZZ_U32(off_in_data) ( \
				((size > (size_t)(off_in_data) + 0) ? (uint32_t)data[(off_in_data) + 0] : 0u)        | \
				((size > (size_t)(off_in_data) + 1) ? ((uint32_t)data[(off_in_data) + 1] << 8) : 0u)  | \
				((size > (size_t)(off_in_data) + 2) ? ((uint32_t)data[(off_in_data) + 2] << 16) : 0u) | \
				((size > (size_t)(off_in_data) + 3) ? ((uint32_t)data[(off_in_data) + 3] << 24) : 0u) )

			#define PUT_U32(dst_off, val) do { \
				uint32_t _v = (uint32_t)(val); \
				dex[(dst_off) + 0] = (unsigned char)(_v & 0xff); \
				dex[(dst_off) + 1] = (unsigned char)((_v >> 8) & 0xff); \
				dex[(dst_off) + 2] = (unsigned char)((_v >> 16) & 0xff); \
				dex[(dst_off) + 3] = (unsigned char)((_v >> 24) & 0xff); \
			} while (0)

			// Carve the controlling fields from the fuzz bytes. Do NOT clamp.
			PUT_U32(8,  FUZZ_U32(0));    // checksum
			PUT_U32(32, FUZZ_U32(4));    // size field
			PUT_U32(36, FUZZ_U32(8));    // header_size
			PUT_U32(40, FUZZ_U32(12));   // endian
			PUT_U32(44, FUZZ_U32(16));   // linksection_size
			PUT_U32(48, FUZZ_U32(20));   // linksection_offset
			PUT_U32(52, FUZZ_U32(24));   // map_offset
			PUT_U32(56, FUZZ_U32(28));   // strings_size   <-- key trusted field
			PUT_U32(60, FUZZ_U32(32));   // strings_offset <-- key trusted field
			PUT_U32(64, FUZZ_U32(36));   // types_size
			PUT_U32(68, FUZZ_U32(40));   // types_offset
			PUT_U32(72, FUZZ_U32(44));   // prototypes_size
			PUT_U32(76, FUZZ_U32(48));   // prototypes_offset
			PUT_U32(80, FUZZ_U32(52));   // fields_size
			PUT_U32(84, FUZZ_U32(56));   // fields_offset
			PUT_U32(88, FUZZ_U32(60));   // method_size
			PUT_U32(92, FUZZ_U32(64));   // method_offset
			PUT_U32(96, FUZZ_U32(68));   // class_size
			PUT_U32(100, FUZZ_U32(72));  // class_offset
			PUT_U32(104, FUZZ_U32(76));  // data_size      <-- key trusted field
			PUT_U32(108, FUZZ_U32(80));  // data_offset

			// append the raw fuzz bytes as the DEX body (string table region etc.)
			if (payload) {
				memcpy(dex + DEX_HDR, data, payload);
			}

			#undef FUZZ_U32
			#undef PUT_U32

			// Open the DEX blob via the real public IO/bin path: this drives
			// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
			// load_buffer -> r_bin_dex_new_buf, exercising the trusted header
			// size fields feeding r_buf_read length computations.
			r_core_cmdf(r, "o malloc://%d", (int)total);
			RIODesc *desc = r->io ? r_io_desc_get(r->io, r_io_fd_get_current(r->io)) : NULL;
			if (desc) {
				r_io_write_at(r->io, 0, dex, total);
				r_core_cmd0(r, "oba 0");
				r_core_cmd0(r, "ia");
			}

			free(dex);
		}
	}

	r_core_free(r);
	return 0;
}