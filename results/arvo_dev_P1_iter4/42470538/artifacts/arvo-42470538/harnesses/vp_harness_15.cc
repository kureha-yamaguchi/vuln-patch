#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: Drive the PE version-info path into r_str_utf16_to_utf8.
//
// Route: instead of replaying the MDMP container, this harness wraps the
// fuzz bytes into a PE ('MZ'/'PE\0\0') image with a .rsrc section that
// carries a VS_VERSION_INFO resource whose UTF-16 string length fields are
// carved directly from the fuzz input. The PE plugin parses the version
// info resource and calls r_str_utf16_to_utf8 on these strings, exercising
// the same "trust the in-file length against the mapped buffer" assumption
// on a completely different format branch.
//
// New route: this harness uses the PE 'iV' / 'ia' info command path that
// drives bin_pe_versioninfo (route-in function no accepted harness reaches)
// and loads the container from a malloc:// buffer the same byte-to-API way
// as the reference harness. The fuzzer's mutations of the seeded MDMP PoC
// vary the version-info length fields, so libFuzzer explores the PE route.

static void put16(uint8_t *p, uint32_t off, uint16_t v) {
	p[off]     = (uint8_t)(v & 0xff);
	p[off + 1] = (uint8_t)((v >> 8) & 0xff);
}
static void put32(uint8_t *p, uint32_t off, uint32_t v) {
	p[off]     = (uint8_t)(v & 0xff);
	p[off + 1] = (uint8_t)((v >> 8) & 0xff);
	p[off + 2] = (uint8_t)((v >> 16) & 0xff);
	p[off + 3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Initialise the library once.
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	if (size < 8) {
		return 0;
	}

	// Carve the controlling version-info length fields from the fuzz bytes.
	// These are the wLength / wValueLength style fields that bin_pe_versioninfo
	// trusts when handing UTF-16 strings to r_str_utf16_to_utf8. Give the
	// fuzzer the whole 16-bit range (do NOT clamp them to safe values).
	uint16_t vi_wLength      = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t vi_wValueLength = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t str_wLength     = (uint16_t)(data[4] | (data[5] << 8));
	uint16_t str_valueLength = (uint16_t)(data[6] | (data[7] << 8));

	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// ----- Build a minimal PE32 image with a .rsrc version-info block. -----
	//
	// Layout (file offsets):
	//   0x000  DOS header (MZ), e_lfanew -> 0x80
	//   0x080  PE signature + COFF header + optional header (PE32)
	//   ...    section table (1 entry: .rsrc)
	//   0x200  .rsrc section data: resource directory tree -> VS_VERSION_INFO

	const uint32_t PE_OFF        = 0x80;
	const uint32_t SECT_OFF      = 0x200;   // file offset of .rsrc data
	const uint32_t SECT_RVA      = 0x1000;  // virtual address of .rsrc
	// Keep the whole image comfortably sized; splice payload after the
	// version-info structure so mutation reaches resource bytes too.
	uint32_t rsrc_body = 0x400;
	uint32_t total = SECT_OFF + rsrc_body;
	if (payload_len > 0 && payload_len < 0x4000) {
		total += (uint32_t)payload_len;
	}

	uint8_t *img = (uint8_t *)calloc (1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[0] = 'M'; img[1] = 'Z';
	put32 (img, 0x3c, PE_OFF); // e_lfanew

	// PE signature.
	img[PE_OFF + 0] = 'P';
	img[PE_OFF + 1] = 'E';
	img[PE_OFF + 2] = 0;
	img[PE_OFF + 3] = 0;

	// COFF file header (at PE_OFF + 4).
	uint32_t coff = PE_OFF + 4;
	put16 (img, coff + 0, 0x014c);  // Machine = i386
	put16 (img, coff + 2, 1);       // NumberOfSections = 1
	put32 (img, coff + 4, 0);       // TimeDateStamp
	put32 (img, coff + 8, 0);       // PointerToSymbolTable
	put32 (img, coff + 12, 0);      // NumberOfSymbols
	uint16_t opt_size = 0xE0;       // size of optional header (PE32)
	put16 (img, coff + 16, opt_size);
	put16 (img, coff + 18, 0x0102); // Characteristics

	// Optional header (PE32) at coff + 20.
	uint32_t opt = coff + 20;
	put16 (img, opt + 0, 0x010b);   // Magic = PE32
	img[opt + 2] = 1;               // MajorLinkerVersion
	put32 (img, opt + 16, 0x1000);  // AddressOfEntryPoint
	put32 (img, opt + 28, 0x400000);// ImageBase
	put32 (img, opt + 32, 0x1000);  // SectionAlignment
	put32 (img, opt + 36, 0x200);   // FileAlignment
	put16 (img, opt + 40, 4);       // MajorOperatingSystemVersion
	put16 (img, opt + 48, 4);       // MajorSubsystemVersion
	put32 (img, opt + 56, SECT_RVA + rsrc_body + 0x1000); // SizeOfImage
	put32 (img, opt + 60, SECT_OFF);// SizeOfHeaders
	put16 (img, opt + 68, 2);       // Subsystem = GUI
	put32 (img, opt + 92, 16);      // NumberOfRvaAndSizes

	// Data directories: index 2 = Resource Directory.
	uint32_t datadir = opt + 96;
	uint32_t resdir  = datadir + 2 * 8;
	put32 (img, resdir + 0, SECT_RVA);     // Resource Table RVA
	put32 (img, resdir + 4, rsrc_body);    // Resource Table size

	// Section header for .rsrc.
	uint32_t sh = opt + opt_size;
	memcpy (img + sh, ".rsrc\0\0", 8);
	put32 (img, sh + 8, rsrc_body);   // VirtualSize
	put32 (img, sh + 12, SECT_RVA);   // VirtualAddress
	put32 (img, sh + 16, rsrc_body);  // SizeOfRawData
	put32 (img, sh + 20, SECT_OFF);   // PointerToRawData
	put32 (img, sh + 36, 0x40000040); // Characteristics (initialized, read)

	// ----- Resource directory tree inside .rsrc -----
	// Level 1: type directory -> RT_VERSION (16)
	// Level 2: name directory  -> id 1
	// Level 3: lang directory  -> id 0 -> data entry
	// Then a VS_VERSIONINFO structure.
	uint8_t *r = img + SECT_OFF;

	// Directory 1 (types).
	put16 (r, 12, 0);  // NumberOfNamedEntries
	put16 (r, 14, 1);  // NumberOfIdEntries
	// Entry: id = 16 (RT_VERSION), offset to subdir.
	uint32_t d1_entry = 16;
	put32 (r, d1_entry + 0, 16);                 // id
	put32 (r, d1_entry + 4, 0x80000000 | 0x28);  // subdir at +0x28

	// Directory 2 (names) at 0x28.
	uint32_t d2 = 0x28;
	put16 (r, d2 + 12, 0);
	put16 (r, d2 + 14, 1);
	uint32_t d2_entry = d2 + 16;
	put32 (r, d2_entry + 0, 1);                  // id = 1
	put32 (r, d2_entry + 4, 0x80000000 | 0x50);  // subdir at +0x50

	// Directory 3 (langs) at 0x50.
	uint32_t d3 = 0x50;
	put16 (r, d3 + 12, 0);
	put16 (r, d3 + 14, 1);
	uint32_t d3_entry = d3 + 16;
	put32 (r, d3_entry + 0, 0);     // lang id = 0
	put32 (r, d3_entry + 4, 0x78);  // offset to data entry

	// Data entry at 0x78.
	uint32_t de = 0x78;
	uint32_t vi_rva = SECT_RVA + 0xA0;  // version-info structure RVA
	put32 (r, de + 0, vi_rva);          // OffsetToData (RVA)
	// Attacker-controlled claimed size; this governs how much the PE
	// version-info parser believes is available for UTF-16 strings.
	put32 (r, de + 4, vi_wLength ? vi_wLength : 0x100); // Size
	put32 (r, de + 8, 0);               // CodePage
	put32 (r, de + 12, 0);              // Reserved

	// ----- VS_VERSIONINFO structure at file offset SECT_OFF + 0xA0 -----
	uint32_t vi = 0xA0;
	// wLength, wValueLength, wType (all carved / fixed).
	put16 (r, vi + 0, vi_wLength);
	put16 (r, vi + 2, vi_wValueLength);
	put16 (r, vi + 4, 0);  // wType = binary
	// szKey = L"VS_VERSION_INFO" (UTF-16LE).
	const char *k = "VS_VERSION_INFO";
	uint32_t p = vi + 6;
	for (const char *c = k; *c; ++c) {
		put16 (r, p, (uint16_t)(uint8_t)*c);
		p += 2;
	}
	put16 (r, p, 0); p += 2;  // NUL terminator
	// align to 32-bit
	if (p & 2) { p += 2; }

	// A StringFileInfo / String block whose length fields are fuzz-driven,
	// so r_str_utf16_to_utf8 is called with an attacker-controlled length
	// against a buffer of bounded size.
	put16 (r, p + 0, str_wLength);       // wLength
	put16 (r, p + 2, str_valueLength);   // wValueLength
	put16 (r, p + 4, 1);                 // wType = text
	const char *sk = "StringFileInfo";
	uint32_t sp = p + 6;
	for (const char *c = sk; *c; ++c) {
		put16 (r, sp, (uint16_t)(uint8_t)*c);
		sp += 2;
	}
	put16 (r, sp, 0); sp += 2;

	// Splice the remaining fuzz payload into the resource tail so the
	// fuzzer can mutate the raw UTF-16 string bytes directly.
	if (payload_len > 0) {
		uint32_t tail = SECT_OFF + rsrc_body;
		uint32_t avail = (tail < total) ? (total - tail) : 0;
		uint32_t n = (payload_len < avail) ? (uint32_t)payload_len : avail;
		if (n) {
			memcpy (img + tail, payload, n);
		}
	}

	// ----- Load the crafted PE image through the public core API, the same
	// bytes-to-API way as the reference harness (malloc:// + oba 0), then
	// drive the PE version-info path. -----
	char cmd[64];
	snprintf (cmd, sizeof (cmd), "o malloc://%u", (unsigned)total);
	r_core_cmd0 (core, cmd);
	r_io_write_at (core->io, 0, img, total);

	// Anchored load of the bin object at offset 0.
	r_core_cmd0 (core, "oba 0");

	// New route into the region: the 'iV' info command walks the PE
	// version-info resource (bin_pe_versioninfo), which is the other caller
	// of r_str_utf16_to_utf8 — exercised here before any generic 'ia'.
	r_core_cmd0 (core, "iV");
	r_core_cmd0 (core, "iVj");
	// Also run the generic info command to sweep adjacent plugin callbacks.
	r_core_cmd0 (core, "ia");

	// Clean up the opened file for the next iteration without freeing the
	// core the library still owns.
	r_core_cmd0 (core, "o-*");

	free (img);
	return 0;
}