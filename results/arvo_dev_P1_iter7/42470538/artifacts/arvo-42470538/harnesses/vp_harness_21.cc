#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Helpers to emit little-endian integers into a growing buffer.
static void put16(unsigned char *b, size_t off, uint16_t v) {
	b[off] = v & 0xff;
	b[off + 1] = (v >> 8) & 0xff;
}
static void put32(unsigned char *b, size_t off, uint32_t v) {
	b[off] = v & 0xff;
	b[off + 1] = (v >> 8) & 0xff;
	b[off + 2] = (v >> 16) & 0xff;
	b[off + 3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// We want to reach bin_pe_versioninfo() -> r_str_utf16_to_utf8().
	// This is the H2 sibling: the faulting helper trusts len_src and the src
	// buffer extent; any caller handing it a len_src larger than the real
	// mapped resource overreads. The PE version-info extractor derives the
	// UTF-16 length from file-controlled resource fields, so we carve those
	// out of the fuzz bytes and give libFuzzer the whole range unclamped.

	if (size < 16) {
		return 0;
	}

	// Carve controlling fields from the first bytes. The fuzzer OWNS these:
	//   ctrl_len  : wLength / value length the version block advertises
	//   key_pad   : how many UTF-16 string bytes we actually place
	uint16_t ctrl_len = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t val_len  = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t str_type = (uint16_t)(data[4] | (data[5] << 8));

	// Remaining bytes become the raw resource payload (UTF-16 string data),
	// so mutations of the PoC vary the string content and length directly.
	const uint8_t *payload = data + 6;
	size_t payload_sz = size - 6;
	if (payload_sz > 4096) {
		payload_sz = 4096; // keep per-input work small/fast
	}

	// ---- Build a minimal PE container in memory ----
	// Layout:
	//   0x00  MZ header (e_lfanew -> PE header)
	//   PE signature + COFF header + optional header + 1 section (.rsrc)
	//   .rsrc raw data = a crafted resource directory pointing at a
	//         VS_VERSION_INFO-like block whose length fields are
	//         fuzzer-controlled and may exceed the real mapped bytes.

	static const uint32_t PE_OFF = 0x80;
	static const uint32_t SECT_RAW_OFF = 0x200; // .rsrc file offset
	static const uint32_t SECT_RVA = 0x1000;

	size_t rsrc_sz = 0x400 + payload_sz;
	size_t total = SECT_RAW_OFF + rsrc_sz;
	if (total < 0x600) {
		total = 0x600;
	}
	unsigned char *pe = (unsigned char *)calloc(1, total);
	if (!pe) {
		return 0;
	}

	// DOS header.
	pe[0] = 'M';
	pe[1] = 'Z';
	put32(pe, 0x3c, PE_OFF); // e_lfanew

	// PE signature.
	pe[PE_OFF + 0] = 'P';
	pe[PE_OFF + 1] = 'E';
	pe[PE_OFF + 2] = 0;
	pe[PE_OFF + 3] = 0;

	// COFF File Header (20 bytes) at PE_OFF+4.
	size_t coff = PE_OFF + 4;
	put16(pe, coff + 0, 0x014c);          // Machine = i386
	put16(pe, coff + 2, 1);               // NumberOfSections
	put32(pe, coff + 4, 0);               // TimeDateStamp
	put32(pe, coff + 8, 0);               // PointerToSymbolTable
	put32(pe, coff + 12, 0);              // NumberOfSymbols
	put16(pe, coff + 16, 0xE0);           // SizeOfOptionalHeader
	put16(pe, coff + 18, 0x010F);         // Characteristics (executable image)

	// Optional Header (PE32) at coff+20.
	size_t opt = coff + 20;
	put16(pe, opt + 0, 0x010b);           // Magic = PE32
	put32(pe, opt + 16, 0x1000);          // AddressOfEntryPoint
	put32(pe, opt + 28, 0x400000);        // ImageBase
	put32(pe, opt + 32, 0x1000);          // SectionAlignment
	put32(pe, opt + 36, 0x200);           // FileAlignment
	put16(pe, opt + 40, 4);               // MajorOSVersion
	put32(pe, opt + 56, SECT_RVA + (uint32_t)rsrc_sz); // SizeOfImage
	put32(pe, opt + 60, SECT_RAW_OFF);    // SizeOfHeaders
	put16(pe, opt + 68, 2);               // Subsystem = GUI
	put32(pe, opt + 92, 16);              // NumberOfRvaAndSizes

	// Data directory entry [2] = Resource Table.
	// DataDirectory begins at opt+96; entry 2 at opt+96+2*8.
	size_t ddir = opt + 96;
	put32(pe, ddir + 2 * 8 + 0, SECT_RVA);             // Resource RVA
	put32(pe, ddir + 2 * 8 + 4, (uint32_t)rsrc_sz);    // Resource size

	// Section header (40 bytes) right after optional header.
	size_t sh = opt + 0xE0;
	memcpy(pe + sh + 0, ".rsrc\0\0", 8);               // Name
	put32(pe, sh + 8, (uint32_t)rsrc_sz);              // VirtualSize
	put32(pe, sh + 12, SECT_RVA);                      // VirtualAddress
	put32(pe, sh + 16, (uint32_t)rsrc_sz);             // SizeOfRawData
	put32(pe, sh + 20, SECT_RAW_OFF);                  // PointerToRawData
	put32(pe, sh + 36, 0x40000040);                    // Characteristics

	// ---- Craft the resource section (IMAGE_RESOURCE_DIRECTORY tree) ----
	// We want a path Type(RT_VERSION=16) -> Name -> Lang -> DataEntry whose
	// data points at a VS_VERSIONINFO block with fuzzer-controlled lengths.
	unsigned char *r = pe + SECT_RAW_OFF;

	// Level 0 (Type directory): 16-byte header + 1 id entry.
	// Header: Characteristics(4) TimeDate(4) MajVer(2) MinVer(2)
	//         NumNamed(2) NumId(2)
	put16(r, 12, 0); // NumberOfNamedEntries
	put16(r, 14, 1); // NumberOfIdEntries
	// Entry (8 bytes) at offset 16: ID=16 (RT_VERSION), offset to subdir.
	put32(r, 16, 16);               // Type ID = RT_VERSION
	put32(r, 20, 0x80000000 | 0x28); // high bit set -> subdir at 0x28

	// Level 1 (Name directory) at 0x28.
	size_t l1 = 0x28;
	put16(r, l1 + 12, 0);
	put16(r, l1 + 14, 1);
	put32(r, l1 + 16, 1);               // Name ID = 1
	put32(r, l1 + 20, 0x80000000 | 0x50); // subdir at 0x50

	// Level 2 (Language directory) at 0x50.
	size_t l2 = 0x50;
	put16(r, l2 + 12, 0);
	put16(r, l2 + 14, 1);
	put32(r, l2 + 16, 0x0409);          // Lang ID
	put32(r, l2 + 20, 0x78);            // -> data entry (high bit clear)

	// IMAGE_RESOURCE_DATA_ENTRY at 0x78 (16 bytes):
	//   OffsetToData(RVA, 4) Size(4) CodePage(4) Reserved(4)
	size_t de = 0x78;
	uint32_t version_block_off = 0x100; // within .rsrc raw
	put32(r, de + 0, SECT_RVA + version_block_off); // RVA of version data
	// Size is fuzzer-controlled -- deliberately may exceed real bytes.
	put32(r, de + 4, ctrl_len ? ctrl_len : (uint32_t)(payload_sz + 0x40));
	put32(r, de + 8, 0);

	// ---- VS_VERSIONINFO block at version_block_off ----
	// struct: wLength(2) wValueLength(2) wType(2) then the key
	// "VS_VERSION_INFO" as UTF-16, then children. The PE plugin walks these
	// as UTF-16 and feeds lengths into r_str_utf16_to_utf8.
	unsigned char *v = r + version_block_off;
	// wLength: fuzzer-controlled total length (may overrun buffer).
	put16(v, 0, ctrl_len ? ctrl_len : (uint16_t)(payload_sz + 0x30));
	// wValueLength: fuzzer-controlled value length.
	put16(v, 2, val_len);
	// wType: 0 = binary, 1 = text; fuzzer-controlled low bit.
	put16(v, 4, (uint16_t)(str_type & 1));

	// Key string "VS_VERSION_INFO" in UTF-16LE.
	static const char *key = "VS_VERSION_INFO";
	size_t ko = 6;
	for (size_t i = 0; key[i]; i++) {
		put16(v, ko, (uint16_t)(unsigned char)key[i]);
		ko += 2;
	}
	put16(v, ko, 0); // NUL terminator
	ko += 2;
	// pad to 4-byte boundary
	while ((ko & 3) != 0) {
		v[ko++] = 0;
	}

	// Splice the fuzzer payload directly as the UTF-16 string value data.
	// The parser will read (ctrl_len/val_len)-worth of UTF-16 from here --
	// if those exceed what we really wrote, r_str_utf16_to_utf8 overreads.
	size_t avail = rsrc_sz - version_block_off - ko;
	size_t copy = payload_sz < avail ? payload_sz : avail;
	if (copy) {
		memcpy(v + ko, payload, copy);
	}

	// ---- Initialise radare2 once and drive the PE through version info ----
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			free(pe);
			return 0;
		}
		// Ensure version-info/string extraction is actually attempted.
		r_config_set_i(core->config, "bin.rawstr", 1);
	}
	if (!core) {
		free(pe);
		return 0;
	}

	// Open an in-memory file sized to our PE, write the bytes in.
	r_core_cmdf(core, "o malloc://%d", (int)total);
	r_io_write_at(core->io, 0, pe, total);

	// Load bin info for the current fd -> selects the PE plugin by magic,
	// building the RBinObject (r_bin_object_new -> set_items). This is the
	// same deep load path as the crash, but entered via the PE dialect.
	r_core_cmd0(core, "oba 0");

	// NEW ROUTE: iV triggers bin_pe_versioninfo() -> r_str_utf16_to_utf8().
	// No accepted harness drives the version-info extractor with a PE
	// carrying a fuzzer-controlled VS_VERSIONINFO length.
	r_core_cmd0(core, "iV");

	// Also exercise the generic info/strings paths around the same object
	// so a fix limited to one caller still gets probed here.
	r_core_cmd0(core, "iVj");
	r_core_cmd0(core, "iz");

	// Clean up this file's state so the next input starts fresh; keep the
	// core alive for speed.
	r_core_cmd0(core, "o-*");

	free(pe);
	return 0;
}