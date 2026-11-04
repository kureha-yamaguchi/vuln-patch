#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build a minimal PE32 container with a .rsrc section containing a
// VS_VERSIONINFO-ish block. We splice fuzz bytes into the length fields and
// the UTF-16 string area so that the PE version-info parser (which ends up
// calling r_str_utf16_to_utf8) sees attacker-controlled lengths/offsets.
//
// The route in: r_core "oba 0" loads the bin, then "iV"/"ii" style info
// commands walk the resource/version info -> bin_pe_versioninfo ->
// r_str_utf16_to_utf8. This path is distinct from the MDMP route and from
// the generic "ia" reference harness.

static void w16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 16) {
		return 0;
	}

	// Carve controlling fields directly from the fuzz input so libFuzzer
	// gets the whole range of these values (NOT clamped to safe bounds).
	uint16_t vi_wLength      = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t vi_wValueLength = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t vi_wType        = (uint16_t)(data[4] | (data[5] << 8));
	uint32_t rsrc_vsize      = (uint32_t)(data[6] | (data[7] << 8) |
	                                      (data[8] << 16) | (data[9] << 24));
	// Remaining bytes become the UTF-16 string payload of the version block.
	const uint8_t *payload = data + 10;
	size_t payload_len = size - 10;

	// ---- Layout constants ----
	const uint32_t SECT_RAWOFF = 0x400;   // file offset of .rsrc raw data
	const uint32_t SECT_RVA    = 0x1000;  // virtual address of .rsrc

	// Compose a resource-tree-ish blob that the PE resource parser can walk.
	// We keep it small: image size = SECT_RAWOFF + resource body.
	uint32_t res_body_len = (uint32_t)(0x200 + payload_len);
	uint32_t total = SECT_RAWOFF + res_body_len;
	if (total < 0x600) total = 0x600;
	if (total > (1u << 20)) {
		return 0; // keep it fast/small
	}

	uint8_t *img = (uint8_t *)calloc (1, total);
	if (!img) {
		return 0;
	}

	// ---- DOS header ----
	img[0] = 'M'; img[1] = 'Z';
	w32 (img + 0x3c, 0x80); // e_lfanew -> PE header at 0x80

	uint32_t pe = 0x80;
	// ---- PE signature ----
	img[pe + 0] = 'P'; img[pe + 1] = 'E'; img[pe + 2] = 0; img[pe + 3] = 0;

	// ---- COFF File Header ----
	uint32_t coff = pe + 4;
	w16 (img + coff + 0, 0x014c);     // Machine = i386
	w16 (img + coff + 2, 2);          // NumberOfSections = 2 (.text, .rsrc)
	w32 (img + coff + 4, 0);          // TimeDateStamp
	w32 (img + coff + 8, 0);          // PointerToSymbolTable
	w32 (img + coff + 12, 0);         // NumberOfSymbols
	w16 (img + coff + 16, 0xE0);      // SizeOfOptionalHeader
	w16 (img + coff + 18, 0x0102);    // Characteristics (executable)

	// ---- Optional Header (PE32) ----
	uint32_t opt = coff + 20;
	w16 (img + opt + 0, 0x10b);       // Magic = PE32
	img[opt + 2] = 6;                 // MajorLinkerVersion
	w32 (img + opt + 16, 0x1000);     // AddressOfEntryPoint
	w32 (img + opt + 28, 0x10000000); // ImageBase
	w32 (img + opt + 32, 0x1000);     // SectionAlignment
	w32 (img + opt + 36, 0x200);      // FileAlignment
	w16 (img + opt + 40, 4);          // MajorOSVersion
	w16 (img + opt + 48, 4);          // MajorSubsystemVersion
	w32 (img + opt + 56, SECT_RVA + 0x2000); // SizeOfImage
	w32 (img + opt + 60, 0x400);      // SizeOfHeaders
	w16 (img + opt + 68, 2);          // Subsystem = GUI
	w32 (img + opt + 92, 16);         // NumberOfRvaAndSizes

	// Data directories. Index 2 = Resource Table.
	uint32_t dd = opt + 96;
	w32 (img + dd + 2 * 8 + 0, SECT_RVA);     // Resource table RVA
	w32 (img + dd + 2 * 8 + 4, res_body_len); // Resource table size

	// ---- Section headers (start right after optional header) ----
	uint32_t sh = opt + 0xE0;

	// .text
	memcpy (img + sh, ".text\0\0", 8);
	w32 (img + sh + 8, 0x200);        // VirtualSize
	w32 (img + sh + 12, 0x1000);      // VirtualAddress
	w32 (img + sh + 16, 0x200);       // SizeOfRawData
	w32 (img + sh + 20, 0x200);       // PointerToRawData
	w32 (img + sh + 36, 0x60000020);  // Characteristics (code|exec|read)

	// .rsrc
	uint32_t sh2 = sh + 40;
	memcpy (img + sh2, ".rsrc\0\0", 8);
	w32 (img + sh2 + 8, rsrc_vsize);  // VirtualSize (fuzzed)
	w32 (img + sh2 + 12, SECT_RVA);   // VirtualAddress
	w32 (img + sh2 + 16, res_body_len); // SizeOfRawData
	w32 (img + sh2 + 20, SECT_RAWOFF);  // PointerToRawData
	w32 (img + sh2 + 36, 0x40000040); // Characteristics (initialized|read)

	// ---- Resource directory body at SECT_RAWOFF ----
	// Minimal resource directory tree: root -> type RT_VERSION(16) ->
	// name -> lang -> data entry pointing at our VS_VERSIONINFO block.
	uint8_t *rb = img + SECT_RAWOFF;

	// Root IMAGE_RESOURCE_DIRECTORY (16 bytes) + 1 id entry (8 bytes)
	w16 (rb + 12, 0); // NumberOfNamedEntries
	w16 (rb + 14, 1); // NumberOfIdEntries
	// Entry 0: type id = 16 (RT_VERSION), offset to subdir
	w32 (rb + 16, 16);              // Name = 16
	w32 (rb + 20, 0x80000000 | 32); // OffsetToData -> subdir at +32

	// Level 2 directory at +32
	uint32_t l2 = 32;
	w16 (rb + l2 + 12, 0);
	w16 (rb + l2 + 14, 1);
	w32 (rb + l2 + 16, 1);                 // Name/id = 1
	w32 (rb + l2 + 20, 0x80000000 | 64);   // -> level 3 at +64

	// Level 3 directory at +64
	uint32_t l3 = 64;
	w16 (rb + l3 + 12, 0);
	w16 (rb + l3 + 14, 1);
	w32 (rb + l3 + 16, 0x0409);            // lang id
	w32 (rb + l3 + 20, 96);                // -> data entry at +96 (leaf)

	// IMAGE_RESOURCE_DATA_ENTRY at +96 (16 bytes)
	uint32_t de = 96;
	uint32_t vi_rva = SECT_RVA + 128;      // RVA of version info block
	w32 (rb + de + 0, vi_rva);             // OffsetToData (RVA)
	// Size is fuzzer-visible: controls how much is parsed.
	w32 (rb + de + 4, (uint32_t)(0x40 + payload_len)); // Size
	w32 (rb + de + 8, 0);                  // CodePage

	// VS_VERSIONINFO structure at offset 128 inside rsrc body.
	uint32_t vi = 128;
	// wLength, wValueLength, wType -- all fuzzed (unchecked length fields).
	w16 (rb + vi + 0, vi_wLength);
	w16 (rb + vi + 2, vi_wValueLength);
	w16 (rb + vi + 4, vi_wType);
	// "VS_VERSION_INFO" as UTF-16LE key.
	const char *key = "VS_VERSION_INFO";
	uint32_t kp = vi + 6;
	for (size_t i = 0; key[i]; i++) {
		w16 (rb + kp + i * 2, (uint16_t)key[i]);
	}
	uint32_t after_key = kp + ((uint32_t)strlen (key) + 1) * 2;

	// Splice the remaining fuzz bytes as the raw (UTF-16) value payload.
	// These bytes, together with the fuzzed length fields above, decide how
	// much r_str_utf16_to_utf8 reads and whether it overruns.
	uint32_t avail = res_body_len > after_key ? res_body_len - after_key : 0;
	uint32_t cp = payload_len < avail ? (uint32_t)payload_len : avail;
	if (cp) {
		memcpy (rb + after_key, payload, cp);
	}

	// ---- Drive through the real public API ----
	RCore *core = r_core_new ();
	if (!core) {
		free (img);
		return 0;
	}

	char cmd[64];
	snprintf (cmd, sizeof (cmd), "o malloc://%u", (unsigned)total);
	r_core_cmd0 (core, cmd);
	r_io_write_at (core->io, 0, img, total);

	// Load the bin from fd 0 -> r_bin_load_io -> PE plugin parse.
	r_core_cmd0 (core, "oba 0");

	// Walk resources / version info. These info subcommands drive the PE
	// plugin's resource + version-info extraction, reaching
	// bin_pe_versioninfo -> r_str_utf16_to_utf8 along the PE branch
	// (a different route than the MDMP sections() crash).
	r_core_cmd0 (core, "iV");   // version info
	r_core_cmd0 (core, "iVj");  // version info, json path
	r_core_cmd0 (core, "ir");   // resources
	r_core_cmd0 (core, "iz");   // strings (walks resource strings too)
	r_core_cmd0 (core, "ii");   // imports / info walk

	r_core_free (core);
	free (img);
	return 0;
}