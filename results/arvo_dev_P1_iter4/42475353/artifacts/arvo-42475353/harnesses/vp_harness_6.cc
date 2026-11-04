#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Little-endian writers
static inline void wr16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static inline void wr32(uint8_t *p, uint32_t v) {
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

	// We build a PE32 container whose header fields are mostly fixed so that
	// bin_pe_init takes the PE32 branch and runs every sub-parser
	// (sections/imports/exports/resource/certificate). Fuzz bytes are spliced
	// into the size fields that the OTHER sub-parsers derive read lengths from,
	// so an underflowing length can reach r_buf_read via buf_read through a
	// different field than the certificate path.

	// Layout:
	//   0x00: DOS header (0x40 bytes), e_lfanew -> 0x40
	//   0x40: PE signature "PE\0\0" + file header (20) + optional header (224)
	//   0x138: section header(s)
	//   then payload (fuzz-controlled tail)

	const uint32_t pe_off = 0x40;
	const uint32_t file_hdr = pe_off + 4;        // 0x44
	const uint32_t opt_hdr = file_hdr + 20;      // 0x58
	const uint32_t num_dd = 16;
	const uint32_t dd_off = opt_hdr + 96;        // data directories start
	const uint32_t sect_off = opt_hdr + 224;     // 0x138 after full 32-bit opt hdr

	const uint32_t num_sections = 2;
	const uint32_t img_sz = sect_off + num_sections * 40 + 64;

	uint8_t *img = (uint8_t *) calloc (1, img_sz);
	if (!img) {
		return 0;
	}

	// --- DOS header ---
	img[0] = 'M'; img[1] = 'Z';
	wr32 (img + 0x3c, pe_off);   // e_lfanew

	// --- PE signature ---
	img[pe_off + 0] = 'P'; img[pe_off + 1] = 'E';
	img[pe_off + 2] = 0;   img[pe_off + 3] = 0;

	// --- File header (IMAGE_FILE_HEADER) ---
	wr16 (img + file_hdr + 0, 0x14c);           // Machine = i386
	wr16 (img + file_hdr + 2, num_sections);    // NumberOfSections
	wr32 (img + file_hdr + 4, 0);               // TimeDateStamp
	wr32 (img + file_hdr + 8, 0);               // PointerToSymbolTable
	wr32 (img + file_hdr + 12, 0);              // NumberOfSymbols
	wr16 (img + file_hdr + 16, 224);            // SizeOfOptionalHeader
	wr16 (img + file_hdr + 18, 0x0102);         // Characteristics (executable)

	// --- Optional header (PE32) ---
	wr16 (img + opt_hdr + 0, 0x10b);            // Magic = PE32
	img[opt_hdr + 2] = 1;                       // MajorLinkerVersion
	wr32 (img + opt_hdr + 16, 0x1000);          // AddressOfEntryPoint
	wr32 (img + opt_hdr + 28, 0x400000);        // ImageBase
	wr32 (img + opt_hdr + 32, 0x1000);          // SectionAlignment
	wr32 (img + opt_hdr + 36, 0x200);           // FileAlignment
	wr16 (img + opt_hdr + 40, 4);               // MajorOSVersion
	wr32 (img + opt_hdr + 56, 0x4000);          // SizeOfImage
	wr32 (img + opt_hdr + 60, sect_off);        // SizeOfHeaders
	wr16 (img + opt_hdr + 68, 2);               // Subsystem
	wr32 (img + opt_hdr + 92, num_dd);          // NumberOfRvaAndSizes

	// --- Carve controlling fields from fuzz input ---
	// Give the fuzzer the FULL range of the size fields that each sub-parser
	// subtracts from; do NOT clamp them to safe values.
	uint32_t f[8];
	memset (f, 0, sizeof (f));
	size_t avail = size < 32 ? size : 32;
	memcpy (f, data, avail);

	// Data directories: each entry is {VirtualAddress, Size} (8 bytes).
	// Index 0 = EXPORT, 1 = IMPORT, 5 = BASERELOC, 4 = SECURITY, etc.
	// Fill several with fuzz-controlled VA/Size so the matching sub-parsers
	// derive read lengths (potentially underflowing) that flow to r_buf_read.

	// EXPORT directory (index 0)
	wr32 (img + dd_off + 0 * 8 + 0, f[0]);      // VA
	wr32 (img + dd_off + 0 * 8 + 4, f[1]);      // Size

	// IMPORT directory (index 1)
	wr32 (img + dd_off + 1 * 8 + 0, f[2]);      // VA
	wr32 (img + dd_off + 1 * 8 + 4, f[3]);      // Size

	// RESOURCE directory (index 2)
	wr32 (img + dd_off + 2 * 8 + 0, f[4]);      // VA
	wr32 (img + dd_off + 2 * 8 + 4, f[5]);      // Size

	// SECURITY directory (index 4) -- certificate path; keep fuzzable too so
	// mutations can wander, but the primary novelty is the import/export route.
	wr32 (img + dd_off + 4 * 8 + 0, f[6]);      // VA
	wr32 (img + dd_off + 4 * 8 + 4, f[7]);      // Size

	// --- Section headers ---
	// Section 0: fuzz-controlled SizeOfRawData / PointerToRawData so the
	// section/rva->paddr machinery feeds untrusted lengths downstream.
	{
		uint8_t *s = img + sect_off;
		memcpy (s, ".text\0\0", 8);              // Name
		wr32 (s + 8, 0x1000);                    // VirtualSize
		wr32 (s + 12, 0x1000);                   // VirtualAddress
		// SizeOfRawData / PointerToRawData from fuzz bytes (unclamped)
		wr32 (s + 16, f[0] ^ f[2]);              // SizeOfRawData
		wr32 (s + 20, f[1] ^ f[3]);             // PointerToRawData
		wr32 (s + 36, 0x60000020);              // Characteristics
	}
	{
		uint8_t *s = img + sect_off + 40;
		memcpy (s, ".data\0\0", 8);
		wr32 (s + 8, 0x1000);                    // VirtualSize
		wr32 (s + 12, 0x2000);                   // VirtualAddress
		wr32 (s + 16, f[4]);                     // SizeOfRawData
		wr32 (s + 20, f[5]);                     // PointerToRawData
		wr32 (s + 36, 0xC0000040);
	}

	// --- Append the raw fuzz payload after the headers ---
	// So the fuzzer's bytes also live where VAs/offsets may point.
	if (size > 0) {
		size_t tail = size;
		if (tail > img_sz - (sect_off + num_sections * 40)) {
			tail = img_sz - (sect_off + num_sections * 40);
		}
		if (tail > 0) {
			memcpy (img + sect_off + num_sections * 40, data, tail);
		}
	}

	// --- Open through a NEW route: write the crafted PE into an IO buffer and
	// drive r_bin_open / r_bin_reload directly (uncovered entry points), so the
	// whole bin_pe_init pipeline runs on a container whose OTHER size fields are
	// corrupted -- a different site than the recorded certificate crash. ---
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) img_sz);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_write_at (core->io, 0, img, img_sz);

		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, 0);
		opt.sz = img_sz;
		opt.pluginname = NULL;

		// Primary new route: r_bin_open (not driven by accepted harnesses as a
		// real route feeding a crafted PE through the import/export parsers).
		r_bin_open (core->bin, uri, &opt);

		// Second new route into the region: r_bin_reload re-runs r_bin_open_io
		// for the same fd, exercising the opt->sz clamping path on our fuzzed
		// container once more.
		r_bin_reload (core->bin, desc->fd, 0);

		r_io_desc_close (desc);
	}

	free (img);

	// Keep the core across inputs for throughput; library owns everything it
	// created above. Reset binfiles so state doesn't accumulate unboundedly.
	r_core_cmd0 (core, "ob-*");

	return 0;
}