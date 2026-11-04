#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: bin_pe_get_certificate via the PE32+ (optional header magic 0x20b) path.
//
// Root cause: bin_pe_get_certificate reads the SECURITY data-directory Size from
// the PE file, checks only vaddr/size against bin->size, then calls
// r_buf_read_at with (size - 8). When Size < 8 the subtraction underflows to a
// huge value passed to r_buf_read as size_t, producing a negative-size read.
//
// This variant builds a minimal MZ + PE32+ (IMAGE_OPTIONAL_HEADER64, magic
// 0x20b) container in-harness so the library takes the Pe64_ template branch,
// and splices fuzz bytes into the SECURITY directory Size / VirtualAddress
// fields so libFuzzer owns the controlling values. The fuzzed input tail is
// written into the malloc:// backing so r_buf_read_at has something to read.
//
// We keep the reference harness's bytes-to-API mapping: the content goes into a
// malloc:// buffer via r_io_write_at, then "oba 0" drives r_bin_open_io ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.

static inline void wr16(ut8 *p, uint16_t v) {
	p[0] = (ut8)(v & 0xff);
	p[1] = (ut8)((v >> 8) & 0xff);
}
static inline void wr32(ut8 *p, uint32_t v) {
	p[0] = (ut8)(v & 0xff);
	p[1] = (ut8)((v >> 8) & 0xff);
	p[2] = (ut8)((v >> 16) & 0xff);
	p[3] = (ut8)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Carve the controlling fields from the fuzz bytes. Give libFuzzer the full
	// range of SECURITY Size / VirtualAddress (no clamping to "safe" values).
	// We need a handful of bytes to drive those fields; the rest is payload.
	if (size < 8) {
		return 0;
	}
	uint32_t sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// Layout: MZ header, then PE headers at e_lfanew, then payload tail.
	const uint32_t e_lfanew = 0x80;
	const uint32_t pe_sig_off = e_lfanew;          // "PE\0\0"
	const uint32_t coff_off = pe_sig_off + 4;      // 20-byte COFF file header
	const uint32_t opt_off = coff_off + 20;        // optional header (PE32+)
	// IMAGE_OPTIONAL_HEADER64: fixed part up to NumberOfRvaAndSizes = 112 bytes,
	// then data directories (16 entries * 8 bytes = 128). SECURITY is index 4.
	const uint32_t opthdr_fixed = 112;
	const uint32_t datadir_off = opt_off + opthdr_fixed;
	const uint32_t num_datadir = 16;
	const uint32_t headers_end = datadir_off + num_datadir * 8;

	size_t total = headers_end + payload_len;
	if (total < headers_end) {
		return 0; // overflow guard
	}

	ut8 *img = (ut8 *)calloc (1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[0] = 'M';
	img[1] = 'Z';
	wr32 (img + 0x3c, e_lfanew); // e_lfanew

	// PE signature.
	img[pe_sig_off + 0] = 'P';
	img[pe_sig_off + 1] = 'E';
	img[pe_sig_off + 2] = 0;
	img[pe_sig_off + 3] = 0;

	// COFF file header.
	wr16 (img + coff_off + 0, 0x8664);          // Machine: AMD64
	wr16 (img + coff_off + 2, 0);               // NumberOfSections
	wr32 (img + coff_off + 4, 0);               // TimeDateStamp
	wr32 (img + coff_off + 8, 0);               // PointerToSymbolTable
	wr32 (img + coff_off + 12, 0);              // NumberOfSymbols
	wr16 (img + coff_off + 16, opthdr_fixed + num_datadir * 8); // SizeOfOptionalHeader
	wr16 (img + coff_off + 18, 0x0022);         // Characteristics

	// Optional header (PE32+). Magic 0x20b selects the 64-bit template branch.
	wr16 (img + opt_off + 0, 0x020b);           // Magic: PE32+
	// SizeOfHeaders at offset 60 in the optional header.
	wr32 (img + opt_off + 60, headers_end);     // SizeOfHeaders
	// NumberOfRvaAndSizes at offset 108.
	wr32 (img + opt_off + 108, num_datadir);

	// Data directory entry 4 = SECURITY: {VirtualAddress, Size}, fuzzer-owned.
	ut8 *sec = img + datadir_off + 4 * 8;
	wr32 (sec + 0, sec_vaddr);
	wr32 (sec + 4, sec_size);

	// Payload tail (so r_buf_read_at at vaddr+8 has backing bytes to read).
	if (payload_len) {
		memcpy (img + headers_end, payload, payload_len);
	}

	// Feed via malloc:// like the reference harness, then drive the IO/bin path.
	r_core_cmdf (core, "o malloc://%zu", total);
	r_io_write_at (core->io, 0, img, total);

	// oba 0: load bin from the current fd's bytes -> r_bin_open_io ->
	// ... -> Pe64 bin_pe_init -> bin_pe_get_certificate.
	r_core_cmd0 (core, "oba 0");

	// Close any opened files so state does not accumulate across inputs.
	r_core_cmd0 (core, "o--");

	free (img);
	return 0;
}