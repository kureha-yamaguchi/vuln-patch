#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: drive a PE image (MZ/PE with a .rsrc VS_VERSIONINFO resource) so the
// pe plugin is selected and r_core_bin_set_env / the info/fields path walks
// the version resource and hands file-controlled wide-char key/value strings
// and lengths to r_str_utf16_to_utf8 the same way the mdmp sections() path
// does — the same unchecked-trust-in-a-length-field root cause, at a
// different call site, reached via a different public entry point
// (r_bin_load_as / r_core_bin_set_env) that no accepted harness exercises.

// Little-endian stores
static void put16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few bytes to derive the attacker-controlled version lengths.
	if (size < 16) {
		return 0;
	}

	// Carve the controlling fields explicitly from the fuzz bytes. These are
	// the values that violate the "length/offset stays inside the resource
	// buffer" assumption inside bin_pe_versioninfo -> r_str_utf16_to_utf8.
	// Give the fuzzer the whole range; do NOT clamp to safe values.
	uint16_t vi_wLength    = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t vi_wValLength = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t sfi_wLength   = (uint16_t)(data[4] | (data[5] << 8));
	uint16_t st_wLength    = (uint16_t)(data[6] | (data[7] << 8));
	uint16_t str_wLength   = (uint16_t)(data[8] | (data[9] << 8));
	uint16_t str_wValLength= (uint16_t)(data[10] | (data[11] << 8));

	// Build a minimal PE32 image with one .rsrc section containing a
	// VS_VERSION_INFO resource whose length fields overrun the resource
	// bounds. Keep headers fixed/correct so the pe plugin is selected.
	const uint32_t IMG_SZ = 0x600;
	uint8_t *img = (uint8_t *)calloc(1, IMG_SZ);
	if (!img) {
		return 0;
	}

	// --- DOS header ---
	img[0] = 'M'; img[1] = 'Z';
	const uint32_t e_lfanew = 0x80;
	put32(img + 0x3c, e_lfanew);

	// --- PE signature ---
	uint8_t *pe = img + e_lfanew;
	pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;

	// --- COFF file header ---
	uint8_t *coff = pe + 4;
	put16(coff + 0, 0x014c);     // Machine = i386
	put16(coff + 2, 1);          // NumberOfSections = 1
	put32(coff + 4, 0);          // TimeDateStamp
	put32(coff + 8, 0);          // PointerToSymbolTable
	put32(coff + 12, 0);         // NumberOfSymbols
	const uint16_t opt_hdr_sz = 0xE0;
	put16(coff + 16, opt_hdr_sz);
	put16(coff + 18, 0x0102);    // Characteristics

	// --- Optional header (PE32) ---
	uint8_t *opt = coff + 20;
	put16(opt + 0, 0x010b);      // Magic PE32
	put32(opt + 16, 0x1000);     // AddressOfEntryPoint
	put32(opt + 28, 0x400000);   // ImageBase
	put32(opt + 32, 0x1000);     // SectionAlignment
	put32(opt + 36, 0x200);      // FileAlignment
	put16(opt + 40, 4);          // MajorOSVersion
	put32(opt + 56, 0x2000);     // SizeOfImage
	put32(opt + 60, 0x200);      // SizeOfHeaders
	put16(opt + 68, 2);          // Subsystem = GUI
	put32(opt + 92, 16);         // NumberOfRvaAndSizes

	// Data directories begin at opt+96; index 2 is the RESOURCE directory.
	const uint32_t rsrc_rva = 0x1000;
	const uint32_t rsrc_fileoff = 0x200;
	const uint32_t rsrc_size = 0x400;
	uint8_t *datadir = opt + 96;
	put32(datadir + 2 * 8 + 0, rsrc_rva);   // RESOURCE dir RVA
	put32(datadir + 2 * 8 + 4, rsrc_size);  // RESOURCE dir size

	// --- Section header (one, ".rsrc") ---
	uint8_t *sh = opt + opt_hdr_sz;
	memset(sh, 0, 8);
	memcpy(sh, ".rsrc", 5);
	put32(sh + 8, rsrc_size);        // VirtualSize
	put32(sh + 12, rsrc_rva);        // VirtualAddress
	put32(sh + 16, rsrc_size);       // SizeOfRawData
	put32(sh + 20, rsrc_fileoff);    // PointerToRawData
	put32(sh + 36, 0x40000040);      // Characteristics

	// --- Resource directory tree inside .rsrc ---
	// Layout: root dir -> type dir (RT_VERSION=16) -> name dir -> lang dir
	//         -> data entry -> VS_VERSION_INFO block.
	uint8_t *rsrc = img + rsrc_fileoff;

	// IMAGE_RESOURCE_DIRECTORY: 16 bytes header, then entries (8 bytes each).
	// root dir: 1 ID entry
	put16(rsrc + 12, 0);             // NumberOfNamedEntries
	put16(rsrc + 14, 1);             // NumberOfIdEntries
	// entry: Id = 16 (RT_VERSION), offset -> type subdir (with high bit set)
	uint32_t type_dir_off = 0x18;
	put32(rsrc + 16, 16);
	put32(rsrc + 20, 0x80000000u | type_dir_off);

	// type dir
	uint8_t *td = rsrc + type_dir_off;
	put16(td + 12, 0);
	put16(td + 14, 1);
	uint32_t name_dir_off = type_dir_off + 24;
	put32(td + 16, 1);                           // name/id = 1
	put32(td + 20, 0x80000000u | name_dir_off);

	// name dir
	uint8_t *nd = rsrc + name_dir_off;
	put16(nd + 12, 0);
	put16(nd + 14, 1);
	uint32_t lang_dir_off = name_dir_off + 24;
	put32(nd + 16, 0x0409);                      // lang = en-US
	put32(nd + 20, 0x80000000u | lang_dir_off);

	// lang dir -> data entry (leaf, high bit clear)
	uint8_t *ld = rsrc + lang_dir_off;
	put16(ld + 12, 0);
	put16(ld + 14, 1);
	uint32_t data_entry_off = lang_dir_off + 24;
	put32(ld + 16, 0x0409);
	put32(ld + 20, data_entry_off);              // offset to data entry

	// IMAGE_RESOURCE_DATA_ENTRY (16 bytes): OffsetToData(RVA), Size, ...
	uint8_t *de = rsrc + data_entry_off;
	uint32_t vi_off = data_entry_off + 16;       // where version block sits
	uint32_t vi_rva = rsrc_rva + vi_off;
	// Make the declared size overrun — fuzzer-controlled via vi_wLength.
	uint32_t data_size = vi_wLength ? vi_wLength : rsrc_size;
	put32(de + 0, vi_rva);
	put32(de + 4, data_size);

	// --- VS_VERSION_INFO block ---
	// struct: wLength, wValueLength, wType, szKey "VS_VERSION_INFO"\0,
	//         (pad) VS_FIXEDFILEINFO, then children (StringFileInfo).
	uint8_t *vi = rsrc + vi_off;
	uint8_t *p = vi;
	put16(p, vi_wLength); p += 2;            // wLength (fuzzed, may overrun)
	put16(p, vi_wValLength); p += 2;         // wValueLength (fuzzed)
	put16(p, 0); p += 2;                     // wType = binary
	// szKey "VS_VERSION_INFO" in UTF-16LE
	static const char *k = "VS_VERSION_INFO";
	for (const char *c = k; *c; c++) { put16(p, (uint16_t)*c); p += 2; }
	put16(p, 0); p += 2;                     // NUL
	// align to 32-bit
	while (((p - vi) & 3) != 0) { *p++ = 0; }
	// VS_FIXEDFILEINFO: signature 0xFEEF04BD + ~0x34 bytes
	put32(p, 0xFEEF04BD); p += 4;
	put32(p, 0x00010000); p += 4;            // struct version
	for (int i = 0; i < 0x2c; i++) { *p++ = 0; }
	while (((p - vi) & 3) != 0) { *p++ = 0; }

	// StringFileInfo child
	uint8_t *sfi = p;
	put16(p, sfi_wLength); p += 2;           // wLength (fuzzed)
	put16(p, 0); p += 2;                     // wValueLength
	put16(p, 1); p += 2;                     // wType = text
	static const char *sk = "StringFileInfo";
	for (const char *c = sk; *c; c++) { put16(p, (uint16_t)*c); p += 2; }
	put16(p, 0); p += 2;
	while (((p - vi) & 3) != 0) { *p++ = 0; }
	(void)sfi;

	// StringTable child "040904b0"
	uint8_t *st = p;
	put16(p, st_wLength); p += 2;            // wLength (fuzzed)
	put16(p, 0); p += 2;                     // wValueLength
	put16(p, 1); p += 2;                     // wType = text
	static const char *stk = "040904b0";
	for (const char *c = stk; *c; c++) { put16(p, (uint16_t)*c); p += 2; }
	put16(p, 0); p += 2;
	while (((p - vi) & 3) != 0) { *p++ = 0; }
	(void)st;

	// String entry: wLength / wValueLength are the key over-long fields;
	// wValueLength is multiplied and used as a UTF-16 length for the value
	// conversion — give it the fuzzer's full range so it can run past the
	// resource bounds (the H3 overrun).
	uint8_t *strent = p;
	put16(p, str_wLength); p += 2;           // wLength (fuzzed)
	put16(p, str_wValLength); p += 2;        // wValueLength (fuzzed, chars)
	put16(p, 1); p += 2;                     // wType = text
	static const char *key = "FileVersion";
	for (const char *c = key; *c; c++) { put16(p, (uint16_t)*c); p += 2; }
	put16(p, 0); p += 2;
	while (((p - vi) & 3) != 0) { *p++ = 0; }
	// value: splice fuzz payload (remaining bytes) as the UTF-16 value chars
	{
		size_t avail = size - 12;
		const uint8_t *payload = data + 12;
		size_t room = (size_t)(img + IMG_SZ - p);
		size_t n = avail < room ? avail : room;
		memcpy(p, payload, n);
		p += n;
	}
	(void)strent;

	// Set up the core and feed the crafted PE through a malloc:// buffer,
	// following the reference harness's bytes->API mapping, then diverge:
	// load via r_bin_load_as (public entry, not used by accepted harnesses)
	// and drive r_core_bin_set_env + the "i" info commands which walk the
	// version resource and reach bin_pe_versioninfo -> r_str_utf16_to_utf8.
	RCore *r = r_core_new();
	if (!r) {
		free(img);
		return 0;
	}

	try {
		r_core_cmdf(r, "o malloc://%u", (unsigned)IMG_SZ);
		r_io_write_at(r->io, 0, img, IMG_SZ);

		int fd = r_io_fd_get_current(r->io);

		// New route: explicitly load as the "pe" plugin through r_bin_load_as
		// (public API; not in the accepted-harness call set).
		r_bin_load_as(r->bin, NULL, 0, 0, 0, fd, r->bin->rawstr, 0, "pe");

		// Also drive the generic bin loader path.
		r_core_cmd0(r, "oba 0");

		// Bind environment: r_core_bin_set_env walks the current binfile and
		// is a region function not exercised by the accepted set.
		RBinFile *bf = r_core_bin_cur(r);
		if (bf) {
			r_core_bin_set_env(r, bf);
		}

		// These info commands fan out into the PE plugin's resource /
		// versioninfo parsing (bin_pe_versioninfo), reaching the UTF-16
		// conversion along the PE route.
		r_core_cmd0(r, "iV");   // version info
		r_core_cmd0(r, "ir");   // resources
		r_core_cmd0(r, "iz");   // strings
		r_core_cmd0(r, "ia");   // the anchored "all info" command
	} catch (...) {
		r_core_free(r);
		free(img);
		return 0;
	}

	r_core_free(r);
	free(img);
	return 0;
}