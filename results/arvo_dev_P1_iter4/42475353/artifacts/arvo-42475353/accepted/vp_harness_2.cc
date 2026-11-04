#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Helpers to splice little-endian values into a buffer.
static void put16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

// Build a minimal PE32+ (magic 0x20b) image whose SECURITY data directory
// Size/VirtualAddress are carved from the fuzz bytes. This drives
// load_buffer -> Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate
// where `size - 8` underflows if the carved Size < 8.
static uint8_t *build_pe64(const uint8_t *data, size_t size, size_t *out_len) {
	// Layout:
	//  0x00 : IMAGE_DOS_HEADER (64 bytes), e_lfanew at 0x3c -> 0x40
	//  0x40 : PE signature "PE\0\0" (4)
	//  0x44 : IMAGE_FILE_HEADER (20)
	//  0x58 : IMAGE_OPTIONAL_HEADER64 start (magic 0x20b)
	//         standard fields + windows fields + 16 data directories
	// Allocate generous, trailing payload copied from fuzz data.
	const size_t opt_off = 0x58;
	// Optional header for PE32+: standard (24) + windows-specific (88) = 112
	// then NumberOfRvaAndSizes + 16*8 data directories.
	const size_t numdirs = 16;
	const size_t datadir_off = opt_off + 112; // offset of first data directory
	const size_t headers_end = datadir_off + numdirs * 8;
	size_t total = headers_end + 64;
	if (size > total) {
		total = headers_end + size; // allow fuzz payload tail
	}
	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return NULL;
	}

	// DOS header
	buf[0] = 'M'; buf[1] = 'Z';
	put32(buf + 0x3c, 0x40); // e_lfanew

	// PE signature
	buf[0x40] = 'P'; buf[0x41] = 'E'; buf[0x42] = 0; buf[0x43] = 0;

	// IMAGE_FILE_HEADER
	put16(buf + 0x44, 0x8664);      // Machine = AMD64
	put16(buf + 0x46, 0);           // NumberOfSections
	// TimeDateStamp etc left zero
	// SizeOfOptionalHeader at offset 0x44+16 = 0x54
	put16(buf + 0x54, 112 + 4 + numdirs * 8); // SizeOfOptionalHeader
	put16(buf + 0x56, 0x0022);      // Characteristics

	// IMAGE_OPTIONAL_HEADER64
	put16(buf + opt_off, 0x020b);   // Magic = PE32+
	// NumberOfRvaAndSizes lives at (datadir_off - 4)
	put32(buf + (datadir_off - 4), (uint32_t)numdirs);

	// SECURITY directory is entry index 4.
	const size_t sec_off = datadir_off + 4 * 8; // VirtualAddress(4) + Size(4)
	uint32_t sec_vaddr = 0;
	uint32_t sec_size = 0;
	// Carve the controlling fields directly from the fuzz input.
	if (size >= 4) {
		sec_vaddr = (uint32_t)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
	}
	if (size >= 8) {
		sec_size = (uint32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
	} else {
		// Deterministically land in the underflow window (Size < 8) for small inputs.
		sec_size = (size & 7);
	}
	put32(buf + sec_off + 0, sec_vaddr); // VirtualAddress (unclamped)
	put32(buf + sec_off + 4, sec_size);  // Size (unclamped, may be < 8)

	// Splice fuzz payload into the header tail so mutations reach the parser.
	if (size) {
		size_t copy = size;
		if (headers_end + copy > total) {
			copy = total - headers_end;
		}
		memcpy(buf + headers_end, data, copy);
	}

	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- Anchor: exact reference-harness byte-to-API mapping ----
	// This keeps the recorded PoC valid as the first seed.
	{
		RCore *r = r_core_new();
		if (r) {
			r_core_cmdf(r, "o malloc://%d", (int)size);
			r_io_write_at(r->io, 0, data, size);
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "ia");
			r_core_free(r);
		}
	}

	// ---- Explore: PE32+ (magic 0x20b) variant into bin_pe_get_certificate ----
	// Same public route (malloc:// + oba 0), but the container is forced into
	// the 64-bit optional-header branch so Pe64_ template instantiation of
	// bin_pe_get_certificate performs the `size - 8` subtraction on the carved
	// SECURITY.Size field.
	{
		size_t pe_len = 0;
		uint8_t *pe = build_pe64(data, size, &pe_len);
		if (pe) {
			RCore *r = r_core_new();
			if (r) {
				r_core_cmdf(r, "o malloc://%d", (int)pe_len);
				r_io_write_at(r->io, 0, pe, pe_len);
				r_core_cmd0(r, "oba 0");
				r_core_cmd0(r, "ia");
				r_core_free(r);
			}
			free(pe);
		}
	}

	return 0;
}