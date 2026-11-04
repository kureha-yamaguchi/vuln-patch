#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: bin_pe_versioninfo route.
//
// Root cause: the UTF-16->UTF-8 helper (r_str_utf16_to_utf8) trusts a
// file-controlled length / source extent and over-reads the heap buffer.
// The crashing PoC drove this through the minidump 'sections' handler, but
// the same helper is reached by the PE plugin when parsing VS_VERSIONINFO
// resources (bin_pe_versioninfo -> ... -> r_str_utf16_to_utf8). The length
// there is derived from resource directory fields that may exceed the mapped
// resource size, i.e. the SAME unchecked-length assumption in a different
// container dialect.
//
// New route vs. accepted set: we build a PE (MZ/PE32) container in-harness so
// the fuzzer starts inside the PE dialect, load it through the public core
// command API, and then issue the version-info ("iV") command which routes
// into bin_pe_versioninfo. We do NOT reach the mdmp site; we reach the PE
// resource path. We also call r_bin_load_as explicitly as a distinct public
// entry into the bin loader region, re-parsing the same bytes through a path
// cmd_open does not take.
//
// The fuzzer owns all the resource/version-info size fields: we splice the raw
// fuzz bytes directly into the resource area of the PE so mutation drives the
// StringFileInfo / value lengths that feed r_str_utf16_to_utf8.

static RCore *g_core = NULL;

static void le16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void le32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

// Build a minimal PE32 with a .rsrc section carrying a resource directory
// pointing at a version-info resource. The resource body is filled with the
// fuzz payload so the version-parser's UTF-16 lengths are attacker-controlled.
// Returns a malloc'd buffer; sets *out_sz.
static uint8_t *build_pe(const uint8_t *data, size_t size, size_t *out_sz) {
	// Layout:
	//   0x00  DOS header (e_magic 'MZ', e_lfanew -> PE)
	//   0x80  PE signature + COFF + optional header + 1 section header
	//   0x200 .rsrc section raw data (resource dir tree + payload)
	const uint32_t pe_off = 0x80;
	const uint32_t rsrc_rva = 0x1000;
	const uint32_t rsrc_raw = 0x200;
	// resource raw size: a header region plus the fuzz payload
	const uint32_t rsrc_hdr = 0x100;
	uint32_t payload = (uint32_t)(size > 0x2000 ? 0x2000 : size);
	uint32_t rsrc_size = rsrc_hdr + payload + 16;
	size_t total = rsrc_raw + rsrc_size;
	if (total < 0x400) total = 0x400;

	uint8_t *b = (uint8_t *)calloc(1, total);
	if (!b) return NULL;

	// DOS header
	b[0] = 'M'; b[1] = 'Z';
	le32(b + 0x3c, pe_off); // e_lfanew

	// PE signature
	uint8_t *pe = b + pe_off;
	pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;

	// COFF header (20 bytes) at pe+4
	uint8_t *coff = pe + 4;
	le16(coff + 0, 0x014c);        // Machine = i386
	le16(coff + 2, 1);             // NumberOfSections
	le32(coff + 4, 0);             // TimeDateStamp
	le32(coff + 8, 0);             // PointerToSymbolTable
	le32(coff + 12, 0);            // NumberOfSymbols
	le16(coff + 16, 0xE0);         // SizeOfOptionalHeader (PE32)
	le16(coff + 18, 0x010f);       // Characteristics

	// Optional header (PE32) at coff+20
	uint8_t *opt = coff + 20;
	le16(opt + 0, 0x010b);         // Magic = PE32
	le32(opt + 16, 0x1000);        // AddressOfEntryPoint
	le32(opt + 28, 0x400000);      // ImageBase
	le32(opt + 32, 0x1000);        // SectionAlignment
	le32(opt + 36, 0x200);         // FileAlignment
	le16(opt + 40, 4);             // MajorOSVersion
	le32(opt + 56, 0x2000);        // SizeOfImage
	le32(opt + 60, 0x200);         // SizeOfHeaders
	le16(opt + 68, 2);             // Subsystem
	le32(opt + 92, 16);            // NumberOfRvaAndSizes
	// Data directories start at opt+96. Resource is index 2 -> offset 96 + 2*8
	uint8_t *dd_rsrc = opt + 96 + 2 * 8;
	le32(dd_rsrc + 0, rsrc_rva);   // VirtualAddress
	le32(dd_rsrc + 4, rsrc_size);  // Size

	// Section header (40 bytes) right after optional header
	uint8_t *sec = opt + 0xE0;
	memcpy(sec, ".rsrc\0\0\0", 8);
	le32(sec + 8, rsrc_size);      // VirtualSize
	le32(sec + 12, rsrc_rva);      // VirtualAddress
	le32(sec + 16, rsrc_size);     // SizeOfRawData
	le32(sec + 20, rsrc_raw);      // PointerToRawData
	le32(sec + 36, 0x40000040);    // Characteristics

	// Resource directory tree inside the .rsrc raw area.
	uint8_t *r = b + rsrc_raw;
	// Root IMAGE_RESOURCE_DIRECTORY (16 bytes) + 1 named/id entry.
	// Type entry for RT_VERSION (16).
	le16(r + 12, 0);               // NumberOfNamedEntries
	le16(r + 14, 1);               // NumberOfIdEntries
	uint8_t *type_entry = r + 16;  // IMAGE_RESOURCE_DIRECTORY_ENTRY (8 bytes)
	le32(type_entry + 0, 16);      // ID = RT_VERSION
	// Points to a subdirectory (high bit set) at offset 0x40 within rsrc.
	le32(type_entry + 4, 0x80000000 | 0x40);

	// Name-level directory at 0x40
	uint8_t *namedir = r + 0x40;
	le16(namedir + 12, 0);
	le16(namedir + 14, 1);
	uint8_t *name_entry = namedir + 16;
	le32(name_entry + 0, 1);       // Name ID = 1
	le32(name_entry + 4, 0x80000000 | 0x60); // subdir at 0x60

	// Language-level directory at 0x60
	uint8_t *langdir = r + 0x60;
	le16(langdir + 12, 0);
	le16(langdir + 14, 1);
	uint8_t *lang_entry = langdir + 16;
	le32(lang_entry + 0, 0);       // lang id 0
	le32(lang_entry + 4, 0x80);    // data entry (high bit clear) at 0x80

	// IMAGE_RESOURCE_DATA_ENTRY at 0x80 (16 bytes).
	// OffsetToData is an RVA into the resource; point at payload area.
	uint8_t *data_entry = r + 0x80;
	uint32_t res_data_rva = rsrc_rva + rsrc_hdr;
	le32(data_entry + 0, res_data_rva);    // OffsetToData (RVA)
	// Size is attacker-controlled; bias toward larger-than-mapped via payload.
	le32(data_entry + 4, payload + 0x40);  // Size (may exceed real payload)
	le32(data_entry + 8, 0);               // CodePage
	le32(data_entry + 12, 0);              // Reserved

	// VS_VERSIONINFO body at rsrc_hdr: fill directly with fuzz bytes so the
	// wLength / wValueLength / UTF-16 key fields parsed by bin_pe_versioninfo
	// are driven by the fuzzer.
	if (payload) {
		memcpy(b + rsrc_raw + rsrc_hdr, data, payload);
	}

	*out_sz = total;
	return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}
	if (!g_core) {
		g_core = r_core_new();
		if (!g_core) {
			return 0;
		}
	}

	size_t pe_sz = 0;
	uint8_t *pe = build_pe(data, size, &pe_sz);
	if (!pe) {
		return 0;
	}

	// Load the PE container through the public core command API (malloc:// io),
	// the same bytes->io mapping the reference harness uses.
	r_core_cmdf(g_core, "o malloc://%d", (int)pe_sz);
	r_io_write_at(g_core->io, 0, pe, pe_sz);

	// Anchor: bind the bin to the mapped buffer.
	r_core_cmd0(g_core, "oba 0");

	// New route: explicitly re-parse via r_bin_load_as (public bin entry point
	// not taken by cmd_open's path) so the PE plugin processes the resource
	// directory independently. This drives r_bin_load_io2 -> r_bin_object_new
	// -> r_bin_object_set_items -> (PE) sections/info.
	int fd = r_io_fd_get_current(g_core->io);
	if (fd >= 0) {
		r_bin_load_as(g_core->bin, g_core->bin->file, 0, 0, 0, fd, 0, 0, "pe");
	}

	// Drive the version-info resource parse, which routes into
	// bin_pe_versioninfo and from there into r_str_utf16_to_utf8 with
	// file-controlled UTF-16 lengths.
	r_core_cmd0(g_core, "iV");
	// Also exercise the generic info/resources printers that touch the same
	// resource-derived UTF-16 fields.
	r_core_cmd0(g_core, "iVj");
	r_core_cmd0(g_core, "ir");
	r_core_cmd0(g_core, "i");

	// Clean up the loaded file so state does not accumulate across inputs.
	r_core_cmd0(g_core, "o-*");

	free(pe);
	return 0;
}