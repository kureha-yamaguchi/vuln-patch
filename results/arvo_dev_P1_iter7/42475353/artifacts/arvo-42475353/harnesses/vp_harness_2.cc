#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive a PE32+ (64-bit) image through the open path so that
// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate executes.
// bin_pe_get_certificate trusts the SECURITY data-directory Size field and
// computes read length as `size - 8` without checking size >= 8. A Size of
// 1..7 underflows into a huge size_t passed to r_buf_read -> negative-size
// memset. The fuzzer owns the SECURITY Size / VirtualAddress fields.
//
// We keep the reference harness's byte-to-API mapping intact: the original
// (data,size) blob is still written to a malloc:// and opened the same way, so
// the recorded PoC continues to reach the vulnerable site. On top of that we
// synthesise a PE32+ container whose SECURITY directory is driven directly by
// the fuzz bytes, so mutations start inside the 64-bit dialect.

static RCore *g_core = NULL;

static void run_blob(const uint8_t *buf, size_t len) {
	RCore *r = r_core_new();
	if (!r) {
		return;
	}
	r_core_cmdf(r, "o malloc://%d", (int)len);
	r_io_write_at(r->io, 0, buf, len);
	// open bin from the already-mapped fd (reaches r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// Pe*_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate).
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
}

// Little-endian stores.
static void wr16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void wr32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- Anchor: feed the PoC bytes to the API exactly as the reference
	// harness does, so the seeded PoC still triggers its path. ----
	run_blob(data, size);

	// ---- Explore: synthesise a PE32+ (Magic 0x20b) container whose SECURITY
	// data-directory Size/VirtualAddress are carved from the fuzz bytes. ----
	if (size < 8) {
		return 0;
	}

	// Carve the controlled fields; give the fuzzer the whole range (no clamp).
	uint32_t sec_size = (uint32_t)data[0]
		| ((uint32_t)data[1] << 8)
		| ((uint32_t)data[2] << 16)
		| ((uint32_t)data[3] << 24);
	uint32_t sec_vaddr = (uint32_t)data[4]
		| ((uint32_t)data[5] << 8)
		| ((uint32_t)data[6] << 16)
		| ((uint32_t)data[7] << 24);

	// Layout:
	//   0x00: DOS header (MZ), e_lfanew at 0x3c -> 0x40
	//   0x40: PE signature "PE\0\0"
	//   0x44: COFF file header (20 bytes)
	//   0x58: optional header (PE32+, Magic 0x20b)
	//          data directory starts at optional header offset + 112
	// PE32+ optional header fixed part is 112 bytes before data directories.
	const uint32_t e_lfanew = 0x40;
	const uint32_t coff_off = e_lfanew + 4;        // 0x44
	const uint32_t opt_off = coff_off + 20;        // 0x58
	const uint32_t opt_fixed = 112;                // PE32+ fixed part size
	const uint32_t numdirs = 16;
	const uint32_t datadir_off = opt_off + opt_fixed;
	const uint32_t opt_size = opt_fixed + numdirs * 8;

	// Total image: headers + a trailing payload area so vaddr+size can fit.
	const uint32_t hdr_end = datadir_off + numdirs * 8;
	uint32_t payload = (uint32_t)(size > 4096 ? 4096 : size);
	uint32_t total = hdr_end + payload + 64;

	uint8_t *img = (uint8_t *)calloc(1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[0] = 'M'; img[1] = 'Z';
	wr32(img + 0x3c, e_lfanew);

	// PE signature.
	img[e_lfanew + 0] = 'P'; img[e_lfanew + 1] = 'E';
	img[e_lfanew + 2] = 0;   img[e_lfanew + 3] = 0;

	// COFF file header.
	wr16(img + coff_off + 0, 0x8664);          // Machine = AMD64
	wr16(img + coff_off + 2, 1);               // NumberOfSections
	wr32(img + coff_off + 4, 0);               // TimeDateStamp
	wr32(img + coff_off + 8, 0);               // PointerToSymbolTable
	wr32(img + coff_off + 12, 0);              // NumberOfSymbols
	wr16(img + coff_off + 16, (uint16_t)opt_size); // SizeOfOptionalHeader
	wr16(img + coff_off + 18, 0x0022);         // Characteristics

	// Optional header (PE32+).
	wr16(img + opt_off + 0, 0x20b);            // Magic = PE32+
	img[opt_off + 2] = 0;                      // MajorLinkerVersion
	img[opt_off + 3] = 0;                      // MinorLinkerVersion
	wr32(img + opt_off + 16, 0x1000);          // AddressOfEntryPoint
	// NumberOfRvaAndSizes at optional offset + 108 (PE32+).
	wr32(img + opt_off + 108, numdirs);

	// Data directories: entry 4 is SECURITY.
	// Each entry: VirtualAddress (4), Size (4).
	const uint32_t security_idx = 4;
	uint8_t *sec = img + datadir_off + security_idx * 8;
	wr32(sec + 0, sec_vaddr);  // VirtualAddress (fuzzer owned)
	wr32(sec + 4, sec_size);   // Size (fuzzer owned; 1..7 underflows)

	// Fill trailing payload with the fuzz bytes so reads have something.
	if (payload) {
		memcpy(img + hdr_end, data, payload);
	}

	run_blob(img, total);
	free(img);

	return 0;
}