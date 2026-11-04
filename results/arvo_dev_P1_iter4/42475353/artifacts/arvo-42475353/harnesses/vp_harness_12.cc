#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: drive bin_pe_get_certificate via the PE32+ (optional header magic 0x20b)
// template instantiation (Pe64_r_bin_pe_new_buf -> bin_pe_init). We build a
// minimal MZ+PE64 image in-harness, splice the fuzzer-controlled SECURITY
// data-directory Size/VirtualAddress into the fields that matter, and open it
// through the public RBin API via r_bin_open / r_core_bin_load (routes that no
// accepted harness uses). The certificate Size<8 underflow in (size - 8) is the
// shared root cause; here it is reached through the 64-bit template.

static inline void w16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static inline void w32(uint8_t *p, uint32_t v) {
	p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Carve the controlling fields from the fuzz bytes. Give libFuzzer the whole
	// range for the SECURITY entry's Size and VirtualAddress (do NOT clamp).
	uint32_t sec_size = 0;
	uint32_t sec_vaddr = 0;
	if (size >= 4) sec_size = (uint32_t)data[0] | ((uint32_t)data[1]<<8) |
	                          ((uint32_t)data[2]<<16) | ((uint32_t)data[3]<<24);
	if (size >= 8) sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5]<<8) |
	                           ((uint32_t)data[6]<<16) | ((uint32_t)data[7]<<24);

	// Build a PE32+ container. Layout:
	//   0x00: MZ DOS header, e_lfanew -> 0x80
	//   0x80: PE signature "PE\0\0"
	//   0x84: COFF file header (20 bytes)
	//   0x98: IMAGE_OPTIONAL_HEADER64 (magic 0x20b), then 16 data directories.
	// Keep it compact; the payload tail is the remaining fuzz bytes so mutations
	// still reach downstream sub-parsers.

	const size_t HDR_OFF_PE = 0x80;
	const size_t OPT_OFF = HDR_OFF_PE + 4 + 20; // after PE sig + COFF header
	// OPTIONAL_HEADER64 standard fields up to NumberOfRvaAndSizes = 0x70 bytes,
	// then 16 directories * 8 bytes = 128 bytes.
	const size_t OPT_STD = 0x70;
	const size_t NUM_DIRS = 16;
	const size_t DIR_OFF = OPT_OFF + OPT_STD;
	const size_t HDR_TOTAL = DIR_OFF + NUM_DIRS * 8;

	// payload tail
	size_t tail = size;
	size_t total = HDR_TOTAL + tail + 64;
	uint8_t *img = (uint8_t *)calloc (1, total);
	if (!img) {
		return 0;
	}

	// DOS header
	img[0] = 'M'; img[1] = 'Z';
	w32 (img + 0x3c, (uint32_t)HDR_OFF_PE); // e_lfanew

	// PE signature
	img[HDR_OFF_PE + 0] = 'P';
	img[HDR_OFF_PE + 1] = 'E';
	img[HDR_OFF_PE + 2] = 0;
	img[HDR_OFF_PE + 3] = 0;

	// COFF file header
	uint8_t *coff = img + HDR_OFF_PE + 4;
	w16 (coff + 0, 0x8664);                         // Machine = AMD64
	w16 (coff + 2, 0);                              // NumberOfSections
	w32 (coff + 4, 0);                              // TimeDateStamp
	w32 (coff + 8, 0);                              // PointerToSymbolTable
	w32 (coff + 12, 0);                             // NumberOfSymbols
	w16 (coff + 16, (uint16_t)(OPT_STD + NUM_DIRS*8)); // SizeOfOptionalHeader
	w16 (coff + 18, 0x2022);                        // Characteristics

	// Optional header (PE32+)
	uint8_t *opt = img + OPT_OFF;
	w16 (opt + 0, 0x20b);     // Magic = PE32+
	opt[2] = 14; opt[3] = 0;  // linker version
	// leave most fields zero; set NumberOfRvaAndSizes at offset 0x6c
	w32 (opt + 0x6c, (uint32_t)NUM_DIRS);

	// Data directories: entry index PE_IMAGE_DIRECTORY_ENTRY_SECURITY = 4.
	// Each entry: VirtualAddress (4), Size (4). Feed fuzzer-controlled values.
	uint8_t *dir = img + DIR_OFF;
	const size_t SECURITY = 4;
	w32 (dir + SECURITY*8 + 0, sec_vaddr);
	w32 (dir + SECURITY*8 + 4, sec_size);

	// append the raw fuzz payload after headers so mutations flow downstream
	if (tail) {
		memcpy (img + HDR_TOTAL, data, tail);
	}

	// Route in via a malloc:// io backend, then the public RBin open path.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_desc_write (desc, img, total);
		r_io_use_fd (core->io, desc->fd);

		// New route: r_bin_open on this fd forces PE64 load_buffer ->
		// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		r_bin_open_io (core->bin, &opt);

		// Also drive r_bin_reload as an alternate entry into r_bin_open_io.
		r_bin_reload (core->bin, desc->fd, 0);

		r_io_desc_close (desc);
	}

	free (img);
	return 0;
}