#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Offsets inside the optional header (PE32+, magic 0x20b) data directory array.
// We synthesise a minimal PE32+ so bin_pe_init -> bin_pe_get_certificate runs
// the 64-bit (Pe64) template instantiation, with SECURITY.Size in 1..7.

static void wr16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void wr32(uint8_t *p, uint32_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			return 0;
		}
	}
	if (size < 16) {
		return 0;
	}

	// Carve the controlling fields from the first bytes so libFuzzer owns them.
	// SECURITY data directory Size and VirtualAddress drive the root cause.
	uint32_t sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// Build a PE32+ image in memory.
	// Layout:
	//   0x00: DOS header (MZ ... e_lfanew @ 0x3c)
	//   PE_OFF: "PE\0\0" + IMAGE_FILE_HEADER (20 bytes) + optional header (PE32+)
	//
	// IMAGE_FILE_HEADER:
	//   Machine(2) NumberOfSections(2) TimeDateStamp(4) PointerToSymbolTable(4)
	//   NumberOfSymbols(4) SizeOfOptionalHeader(2) Characteristics(2)
	//
	// PE32+ optional header through the data directories (minimal):
	//   Magic(2)=0x20b MajorLinkerVersion(1) MinorLinkerVersion(1)
	//   SizeOfCode(4) SizeOfInitializedData(4) SizeOfUninitializedData(4)
	//   AddressOfEntryPoint(4) BaseOfCode(4)
	//   ImageBase(8) SectionAlignment(4) FileAlignment(4)
	//   MajorOSVersion(2) MinorOSVersion(2) MajorImageVersion(2) MinorImageVersion(2)
	//   MajorSubsystemVersion(2) MinorSubsystemVersion(2) Win32VersionValue(4)
	//   SizeOfImage(4) SizeOfHeaders(4) CheckSum(4) Subsystem(2) DllCharacteristics(2)
	//   SizeOfStackReserve(8) SizeOfStackCommit(8)
	//   SizeOfHeapReserve(8) SizeOfHeapCommit(8) LoaderFlags(4)
	//   NumberOfRvaAndSizes(4) then data directories (8 bytes each)
	//
	// The data directory index PE_IMAGE_DIRECTORY_ENTRY_SECURITY == 4.

	const uint32_t PE_OFF = 0x80;
	const uint32_t FILE_HDR_OFF = PE_OFF + 4;
	const uint32_t OPT_HDR_OFF = FILE_HDR_OFF + 20;

	// Optional header field offsets (PE32+):
	// The data directory array starts at OPT_HDR_OFF + 112 for PE32+.
	const uint32_t OPT_MAGIC = OPT_HDR_OFF + 0;
	const uint32_t OPT_NUM_RVA = OPT_HDR_OFF + 108;      // NumberOfRvaAndSizes
	const uint32_t DATADIR_OFF = OPT_HDR_OFF + 112;      // data directories
	const uint32_t NUM_DIRS = 16;
	const uint32_t SIZE_OF_OPT = 112 + NUM_DIRS * 8;     // optional header size

	const uint32_t header_region = DATADIR_OFF + NUM_DIRS * 8;
	size_t total = header_region + payload_len;
	if (total < header_region) {
		return 0;
	}
	// Keep per-input work small.
	if (total > (size_t)(1 << 20)) {
		return 0;
	}

	uint8_t *img = (uint8_t *)calloc (1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[0] = 'M'; img[1] = 'Z';
	wr32 (img + 0x3c, PE_OFF); // e_lfanew

	// PE signature.
	img[PE_OFF + 0] = 'P'; img[PE_OFF + 1] = 'E';
	img[PE_OFF + 2] = 0;    img[PE_OFF + 3] = 0;

	// IMAGE_FILE_HEADER.
	wr16 (img + FILE_HDR_OFF + 0, 0x8664);       // Machine = AMD64 (x86_64)
	wr16 (img + FILE_HDR_OFF + 2, 0);            // NumberOfSections
	wr32 (img + FILE_HDR_OFF + 4, 0);            // TimeDateStamp
	wr32 (img + FILE_HDR_OFF + 8, 0);            // PointerToSymbolTable
	wr32 (img + FILE_HDR_OFF + 12, 0);           // NumberOfSymbols
	wr16 (img + FILE_HDR_OFF + 16, (uint16_t)SIZE_OF_OPT); // SizeOfOptionalHeader
	wr16 (img + FILE_HDR_OFF + 18, 0x0002);      // Characteristics (executable)

	// Optional header (PE32+).
	wr16 (img + OPT_MAGIC, 0x020b);              // PE32+ magic -> Pe64 template
	wr32 (img + OPT_NUM_RVA, NUM_DIRS);          // NumberOfRvaAndSizes

	// SECURITY data directory (index 4): fuzzer-owned VirtualAddress and Size.
	// Do NOT clamp; let the fuzzer drive Size into 1..7 to underflow size-8.
	const uint32_t SEC_IDX = 4;
	uint8_t *sec = img + DATADIR_OFF + SEC_IDX * 8;
	wr32 (sec + 0, sec_vaddr); // VirtualAddress
	wr32 (sec + 4, sec_size);  // Size

	// Append fuzz payload after the header region (acts as section/cert data).
	if (payload_len) {
		memcpy (img + header_region, payload, payload_len);
	}

	// --- Route in: a malloc:// backing + public bin entry points. ---
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)total);

	RIODesc *desc = r_io_open_nomap (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		free (img);
		return 0;
	}
	r_io_desc_write (desc, img, (int)total);
	r_io_use_fd (core->io, desc->fd);

	// NEW ROUTE #1: r_bin_open_io via a freshly configured RBinOptions, forcing
	// the PE plugin. This reaches r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> load_buffer -> Pe64_r_bin_pe_new_buf -> bin_pe_init ->
	// bin_pe_get_certificate on the 64-bit template.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	opt.pluginname = (char *)"pe64";
	r_bin_open_io (core->bin, &opt);

	// NEW ROUTE #2: r_bin_reload — a public entry not exercised by any accepted
	// harness. It drives the same bytes back through r_bin_open_io, giving the
	// certificate parser a second, distinct call path on the same state.
	r_bin_reload (core->bin, desc->fd, 0);

	// NEW ROUTE #3: r_core_bin_load — public core-level loader that also funnels
	// into r_bin_open_io for the current fd. Distinct from the reference
	// harness's "oba 0" command route.
	r_core_bin_load (core, uri, 0);

	// Clean up the io descriptor we own (the library does not own 'img').
	r_io_desc_close (desc);
	free (img);
	return 0;
}