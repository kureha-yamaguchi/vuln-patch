#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: drive a PE image with a .rsrc VS_VERSIONINFO resource into the bin
// loader so that bin_pe_versioninfo() -> r_str_utf16_to_utf8() is reached
// with file-controlled wLength / szKey lengths and string offsets.
//
// Route (new, not used by the accepted r_str_utf16_to_utf8-only harness):
//   r_core_cmd "oba 0"  -> cmd_open -> cmd_open_bin -> r_bin_load_io ->
//   r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
//   r_bin_object_set_items -> (pe info/fields) ... iV/version info path ->
//   bin_pe_versioninfo -> r_str_utf16_to_utf8
//
// We build a minimal MZ+PE header with a .rsrc section whose resource
// directory points at a VS_VERSIONINFO block, and we let the fuzzer own
// the wLength / szKey length fields and the string offsets so a value can
// overrun the mapped resource bounds (the sibling of the mdmp OOB read).

static void wr16(uint8_t *p, uint32_t off, uint16_t v) {
	p[off] = v & 0xff;
	p[off + 1] = (v >> 8) & 0xff;
}
static void wr32(uint8_t *p, uint32_t off, uint32_t v) {
	p[off] = v & 0xff;
	p[off + 1] = (v >> 8) & 0xff;
	p[off + 2] = (v >> 16) & 0xff;
	p[off + 3] = (v >> 24) & 0xff;
}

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

	// Carve fuzzer-controlled fields for the VS_VERSIONINFO block.
	uint16_t vi_wLength = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t vi_wValueLength = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t vi_wType = (uint16_t)(data[4] | (data[5] << 8));
	uint16_t sfi_wLength = (uint16_t)(data[6] | (data[7] << 8));
	uint16_t st_wLength = (uint16_t)(data[8] | (data[9] << 8));
	uint16_t str_wLength = (uint16_t)(data[10] | (data[11] << 8));
	uint16_t str_wValueLength = (uint16_t)(data[12] | (data[13] << 8));

	const uint8_t *tail = data + 14;
	size_t tail_sz = size - 14;

	// Layout.
	const uint32_t IMG_SZ = 0x800;
	uint8_t *img = (uint8_t *)calloc(1, IMG_SZ);
	if (!img) {
		return 0;
	}

	// --- DOS header ---
	img[0] = 'M';
	img[1] = 'Z';
	const uint32_t e_lfanew = 0x80;
	wr32(img, 0x3c, e_lfanew);

	// --- PE signature ---
	uint32_t pe = e_lfanew;
	img[pe + 0] = 'P';
	img[pe + 1] = 'E';
	img[pe + 2] = 0;
	img[pe + 3] = 0;

	// --- COFF header ---
	uint32_t coff = pe + 4;
	wr16(img, coff + 0, 0x014c);   // Machine = i386
	wr16(img, coff + 2, 1);        // NumberOfSections = 1 (.rsrc)
	wr32(img, coff + 4, 0);        // TimeDateStamp
	wr32(img, coff + 8, 0);        // PointerToSymbolTable
	wr32(img, coff + 12, 0);       // NumberOfSymbols
	const uint16_t opt_sz = 0xE0;  // PE32 optional header size
	wr16(img, coff + 16, opt_sz);  // SizeOfOptionalHeader
	wr16(img, coff + 18, 0x0102);  // Characteristics

	// --- Optional header (PE32) ---
	uint32_t opt = coff + 20;
	wr16(img, opt + 0, 0x010b);    // Magic PE32
	wr32(img, opt + 16, 0x1000);   // AddressOfEntryPoint
	wr32(img, opt + 28, 0x400000); // ImageBase
	wr32(img, opt + 32, 0x1000);   // SectionAlignment
	wr32(img, opt + 36, 0x200);    // FileAlignment
	wr16(img, opt + 40, 4);        // MajorOSVersion
	wr32(img, opt + 56, 0x3000);   // SizeOfImage
	wr32(img, opt + 60, 0x200);    // SizeOfHeaders
	wr16(img, opt + 68, 2);        // Subsystem = GUI
	wr32(img, opt + 92, 16);       // NumberOfRvaAndSizes

	// Data directory [2] = Resource Table.
	uint32_t dd = opt + 96;
	const uint32_t RSRC_RVA = 0x2000;
	const uint32_t RSRC_FOFF = 0x400;
	const uint32_t RSRC_SZ = 0x300;
	wr32(img, dd + 2 * 8 + 0, RSRC_RVA);  // Resource Directory RVA
	wr32(img, dd + 2 * 8 + 4, RSRC_SZ);   // size

	// --- Section header: .rsrc ---
	uint32_t sh = opt + opt_sz;
	memcpy(img + sh, ".rsrc\0\0\0", 8);
	wr32(img, sh + 8, RSRC_SZ);    // VirtualSize
	wr32(img, sh + 12, RSRC_RVA);  // VirtualAddress
	wr32(img, sh + 16, RSRC_SZ);   // SizeOfRawData
	wr32(img, sh + 20, RSRC_FOFF); // PointerToRawData
	wr32(img, sh + 36, 0x40000040);// Characteristics (initialized data, read)

	// --- Resource directory tree inside .rsrc ---
	// Level 0: type directory, one named entry -> RT_VERSION (16).
	uint32_t r = RSRC_FOFF;
	// IMAGE_RESOURCE_DIRECTORY (16 bytes)
	wr16(img, r + 12, 0);          // NumberOfNamedEntries
	wr16(img, r + 14, 1);          // NumberOfIdEntries
	// One IMAGE_RESOURCE_DIRECTORY_ENTRY (8 bytes) at r+16
	wr32(img, r + 16 + 0, 16);                 // ID = RT_VERSION
	wr32(img, r + 16 + 4, 0x80000000 | 0x28);  // subdir at offset 0x28
	// Level 1: name/id directory at RSRC_FOFF+0x28
	uint32_t l1 = RSRC_FOFF + 0x28;
	wr16(img, l1 + 12, 0);
	wr16(img, l1 + 14, 1);
	wr32(img, l1 + 16 + 0, 1);                 // ID = 1
	wr32(img, l1 + 16 + 4, 0x80000000 | 0x50); // subdir at offset 0x50
	// Level 2: lang directory at RSRC_FOFF+0x50
	uint32_t l2 = RSRC_FOFF + 0x50;
	wr16(img, l2 + 12, 0);
	wr16(img, l2 + 14, 1);
	wr32(img, l2 + 16 + 0, 0);                 // lang id
	wr32(img, l2 + 16 + 4, 0x78);              // data entry at offset 0x78
	// IMAGE_RESOURCE_DATA_ENTRY at RSRC_FOFF+0x78
	uint32_t de = RSRC_FOFF + 0x78;
	const uint32_t VER_RVA = RSRC_RVA + 0xA0; // where the VS_VERSIONINFO block lives
	const uint32_t VER_FOFF = RSRC_FOFF + 0xA0;
	wr32(img, de + 0, VER_RVA);    // OffsetToData (RVA)
	wr32(img, de + 8, 0x100);      // Size

	// --- VS_VERSIONINFO block at VER_FOFF, fuzzer-controlled lengths ---
	uint32_t v = VER_FOFF;
	wr16(img, v + 0, vi_wLength);       // wLength (fuzzed, may overrun)
	wr16(img, v + 2, vi_wValueLength);  // wValueLength (fuzzed)
	wr16(img, v + 4, vi_wType);         // wType (fuzzed)
	// szKey: "VS_VERSION_INFO" in UTF-16LE.
	const char *key = "VS_VERSION_INFO";
	uint32_t ko = v + 6;
	for (uint32_t i = 0; key[i] && ko + 1 < IMG_SZ; i++) {
		wr16(img, ko, (uint16_t)key[i]);
		ko += 2;
	}
	wr16(img, ko, 0);
	ko += 2;

	// VS_FIXEDFILEINFO signature so parser proceeds, then StringFileInfo.
	uint32_t ffi = (ko + 3) & ~3u;
	if (ffi + 4 < IMG_SZ) {
		wr32(img, ffi, 0xFEEF04BD); // dwSignature
	}
	// StringFileInfo child with fuzzer-controlled lengths.
	uint32_t sfi = ffi + 0x34;
	if (sfi + 6 < IMG_SZ) {
		wr16(img, sfi + 0, sfi_wLength);
		wr16(img, sfi + 2, 0);
		wr16(img, sfi + 4, 1);
	}
	uint32_t st = sfi + 0x20;
	if (st + 6 < IMG_SZ) {
		wr16(img, st + 0, st_wLength);
		wr16(img, st + 2, 0);
		wr16(img, st + 4, 1);
	}
	uint32_t strm = st + 0x20;
	if (strm + 6 < IMG_SZ) {
		wr16(img, strm + 0, str_wLength);       // String.wLength (fuzzed)
		wr16(img, strm + 2, str_wValueLength);  // String.wValueLength (fuzzed)
		wr16(img, strm + 4, 1);                 // wType = text
	}

	// Splice remaining fuzz bytes as the raw key/value wide-string payload,
	// so the attacker-controlled lengths index into fuzzer bytes.
	uint32_t payload = strm + 6;
	for (uint32_t i = 0; i < tail_sz && payload + i < IMG_SZ; i++) {
		img[payload + i] = tail[i];
	}

	// Map the crafted PE into an in-memory file and drive bin loading.
	r_core_cmdf(core, "o malloc://%u", IMG_SZ);
	r_io_write_at(core->io, 0, img, IMG_SZ);

	// Attach the bin to fd 0; this walks the pe plugin's parsers.
	r_core_cmd0(core, "oba 0");
	// Force version-info parsing which reaches bin_pe_versioninfo ->
	// r_str_utf16_to_utf8 with the fuzzed lengths/offsets.
	r_core_cmd0(core, "iV");
	r_core_cmd0(core, "iVj");

	// Clean up IO/bin state for this input so execution stays fast and
	// bounded, but keep the core alive across calls.
	r_core_cmd0(core, "o--");

	free(img);
	return 0;
}