#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: bin_pe_get_certificate on the PE32+ (64-bit) template instantiation.
//
// Root cause: bin_pe_get_certificate reads the SECURITY data-directory .Size
// field and passes `size - 8` (unsigned) to r_buf_read_at/r_buf_read without
// checking size >= 8. A non-zero Size in 1..7 underflows to a huge value and
// the signed `len` parameter of r_buf_read becomes negative -> negative-size
// memset. The 64-bit (Pe64) template copy compiles an independent copy of this
// function, so a fix to only the Pe32 path would miss this route.
//
// We build a minimal PE32+ container in the harness (MZ + PE\0\0 + file header
// with machine x86_64 + optional header magic 0x20b + data directories), and
// splice fuzz-controlled bytes into the SECURITY directory's Size and
// VirtualAddress fields so the fuzzer owns exactly the values that violate the
// assumption. The remaining fuzz bytes are appended so mutation can vary the
// rest of the parse.
//
// We drive it through the real file-load path (o malloc:// + oba + ia), the
// same bytes-to-API mapping as the reference harness, so the recorded PoC
// remains a valid seed.

static RCore *get_core(void) {
	static RCore *r = NULL;
	if (!r) {
		r = r_core_new();
	}
	return r;
}

static inline void w32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}
static inline void w16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need enough fuzz bytes to carve the two controlling fields.
	if (size < 16) {
		return 0;
	}

	// Carve controlling fields for the SECURITY data directory:
	//   .VirtualAddress and .Size  -- give the fuzzer the whole range.
	uint32_t sec_vaddr =
		(uint32_t)data[0] | ((uint32_t)data[1] << 8) |
		((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t sec_size =
		(uint32_t)data[4] | ((uint32_t)data[5] << 8) |
		((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	// Lay out a PE32+ image.
	//
	//   0x00  DOS header (MZ ...), e_lfanew at 0x3c -> PE header offset
	//   PEOFF PE\0\0
	//         IMAGE_FILE_HEADER (20 bytes)
	//         IMAGE_OPTIONAL_HEADER64 (magic 0x20b) with data directories
	//
	// Optional header64 layout (offsets within optional header):
	//   0x00 Magic (2)                = 0x20b
	//   ...
	//   0x5c NumberOfRvaAndSizes (4)
	//   0x70 DataDirectory[0] ...     each entry = {VA(4), Size(4)} = 8 bytes
	// SECURITY is index 4 -> at 0x70 + 4*8 = 0x90.

	const uint32_t PEOFF = 0x80;
	const uint32_t FILE_HDR = PEOFF + 4;          // after "PE\0\0"
	const uint32_t OPT_HDR = FILE_HDR + 20;       // after IMAGE_FILE_HEADER
	const uint32_t OPT_SIZE = 0xF0;               // room for 16 data dirs
	const uint32_t HDR_END = OPT_HDR + OPT_SIZE;

	// Append remaining fuzz payload after the headers so mutations vary it and
	// so vaddr-bounded reads can resolve inside the buffer.
	size_t extra = size; // whole input as trailing payload
	size_t total = HDR_END + extra;
	if (total < HDR_END) {
		return 0;
	}

	uint8_t *img = (uint8_t *)calloc(1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[0] = 'M';
	img[1] = 'Z';
	w32(img + 0x3c, PEOFF); // e_lfanew

	// PE signature.
	img[PEOFF + 0] = 'P';
	img[PEOFF + 1] = 'E';
	img[PEOFF + 2] = 0;
	img[PEOFF + 3] = 0;

	// IMAGE_FILE_HEADER
	//   +0 Machine (2)            = 0x8664 (AMD64)
	//   +2 NumberOfSections (2)
	//   +4 TimeDateStamp (4)
	//   +8 PointerToSymbolTable (4)
	//   +12 NumberOfSymbols (4)
	//   +16 SizeOfOptionalHeader (2)
	//   +18 Characteristics (2)
	w16(img + FILE_HDR + 0, 0x8664);
	w16(img + FILE_HDR + 2, 0);              // NumberOfSections
	w16(img + FILE_HDR + 16, (uint16_t)OPT_SIZE);
	w16(img + FILE_HDR + 18, 0x0002);        // EXECUTABLE_IMAGE

	// IMAGE_OPTIONAL_HEADER64
	w16(img + OPT_HDR + 0x00, 0x020b);       // Magic = PE32+
	// SizeOfHeaders (needed by some bounds): put the header end.
	w32(img + OPT_HDR + 0x3c, HDR_END);      // SizeOfHeaders (offset 0x3c in opt hdr)
	// NumberOfRvaAndSizes at optional header offset 0x6c for PE32+.
	w32(img + OPT_HDR + 0x6c, 16);           // NumberOfRvaAndSizes

	// Data directories begin at optional header offset 0x70 for PE32+.
	const uint32_t DD = OPT_HDR + 0x70;
	// SECURITY is index 4.
	const uint32_t SEC = DD + 4 * 8;
	w32(img + SEC + 0, sec_vaddr); // VirtualAddress (fuzzer owned)
	w32(img + SEC + 4, sec_size);  // Size (fuzzer owned; 1..7 underflows)

	// Splice the raw fuzz bytes into the trailing payload area.
	memcpy(img + HDR_END, data, size);

	RCore *core = get_core();
	if (!core) {
		free(img);
		return 0;
	}

	try {
		char cmd[64];
		snprintf(cmd, sizeof(cmd), "o malloc://%u", (unsigned)total);
		r_core_cmd0(core, cmd);

		r_io_write_at(core->io, 0, img, total);

		// Force the PE bin plugin and drive the file-load path into
		// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.
		r_core_cmd0(core, "oba 0");
		r_core_cmd0(core, "ia");
		r_core_cmd0(core, "ic"); // exercise certificate/class info parse too

		// Tear down the opened file so state does not accumulate across inputs.
		r_core_cmd0(core, "o-*");
	} catch (...) {
		free(img);
		return 0;
	}

	free(img);
	return 0;
}