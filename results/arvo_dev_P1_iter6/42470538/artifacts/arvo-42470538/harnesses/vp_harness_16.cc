#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive r_str_utf16_to_utf8 through bin_pe_versioninfo (the ONLY indexed
// caller of r_str_utf16_to_utf8). That code runs for a PE/COFF file carrying a
// VS_VERSION_INFO resource whose WORD length fields can overstate the real
// UTF-16 string length. We build a minimal MZ+PE container in-harness with a
// .rsrc section holding a version-info resource, splice the fuzzer-owned
// length/offset/string bytes into it, and let the PE plugin walk it.
//
// New route vs. the accepted set: we reach the region via the 'iV' (version
// info) command and r_core_cmd_str_pipe, neither of which existing harnesses
// call, and through the PE plugin rather than the mdmp plugin.

static void le16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void le32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few bytes to carve the controlling fields.
	if (size < 16) {
		return 0;
	}

	// --- Carve the controlling fields from the fuzz input ---
	// These are the WORD/DWORD length fields that r_str_utf16_to_utf8 (via
	// bin_pe_versioninfo) trusts to describe readable UTF-16 bytes. Give the
	// fuzzer the WHOLE 16-bit range; do not clamp to "safe" values.
	uint16_t vi_total_len = (uint16_t)(data[0] | (data[1] << 8));
	uint16_t vi_val_len   = (uint16_t)(data[2] | (data[3] << 8));
	uint16_t sfi_len      = (uint16_t)(data[4] | (data[5] << 8));
	uint16_t st_len       = (uint16_t)(data[6] | (data[7] << 8));
	uint16_t str_len      = (uint16_t)(data[8] | (data[9] << 8));
	uint16_t str_valwords = (uint16_t)(data[10] | (data[11] << 8));

	const uint8_t *payload = data + 12;
	size_t payload_sz = size - 12;

	// --- Build the PE container ---
	// Layout: MZ header @0, PE header @0x80, one section header for ".rsrc",
	// then the .rsrc section data containing a resource directory tree that
	// points at a VS_VERSION_INFO blob built from the fuzzed fields.

	static const uint32_t PE_OFF        = 0x80;
	static const uint32_t SECT_RVA      = 0x1000;
	static const uint32_t SECT_FILEOFF  = 0x400;
	static const uint32_t SECT_SIZE     = 0x2000;
	static const uint32_t IMG_SIZE      = 0x4000;

	size_t total = SECT_FILEOFF + SECT_SIZE;
	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return 0;
	}

	// DOS/MZ header
	buf[0] = 'M'; buf[1] = 'Z';
	le32(buf + 0x3c, PE_OFF); // e_lfanew

	// PE signature
	uint8_t *pe = buf + PE_OFF;
	pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;

	// COFF File Header (20 bytes) at pe+4
	uint8_t *coff = pe + 4;
	le16(coff + 0, 0x014c);  // Machine = i386
	le16(coff + 2, 1);       // NumberOfSections
	le32(coff + 4, 0);       // TimeDateStamp
	le32(coff + 8, 0);       // PointerToSymbolTable
	le32(coff + 12, 0);      // NumberOfSymbols
	le16(coff + 16, 0xE0);   // SizeOfOptionalHeader (PE32)
	le16(coff + 18, 0x0102); // Characteristics (executable, 32-bit)

	// Optional Header (PE32) at coff+20
	uint8_t *opt = coff + 20;
	le16(opt + 0, 0x010b);   // Magic PE32
	le32(opt + 16, 0x1000);  // AddressOfEntryPoint
	le32(opt + 28, 0x400000);// ImageBase
	le32(opt + 32, 0x1000);  // SectionAlignment
	le32(opt + 36, 0x200);   // FileAlignment
	le16(opt + 40, 4);       // MajorOSVersion
	le32(opt + 56, IMG_SIZE);// SizeOfImage
	le32(opt + 60, SECT_FILEOFF); // SizeOfHeaders
	le16(opt + 68, 2);       // Subsystem = GUI
	le32(opt + 92, 16);      // NumberOfRvaAndSizes

	// Data directories begin at opt+96. Resource directory is index 2 (each 8B).
	uint8_t *datadir = opt + 96;
	le32(datadir + 2 * 8 + 0, SECT_RVA);   // RVA of resource dir
	le32(datadir + 2 * 8 + 4, SECT_SIZE);  // size

	// Section header (40 bytes) right after optional header.
	uint8_t *sect = opt + 0xE0;
	memcpy(sect, ".rsrc", 5);
	le32(sect + 8, SECT_SIZE);       // VirtualSize
	le32(sect + 12, SECT_RVA);       // VirtualAddress
	le32(sect + 16, SECT_SIZE);      // SizeOfRawData
	le32(sect + 20, SECT_FILEOFF);   // PointerToRawData
	le32(sect + 36, 0x40000040);     // Characteristics (initialized, read)

	// --- .rsrc section data: resource directory tree ---
	// Three levels: type (RT_VERSION=16) -> name (1) -> language (0) -> data entry.
	uint8_t *rsrc = buf + SECT_FILEOFF;

	// Resource directory header is 16 bytes, then directory entries (8 bytes each).
	// Level 1 (type) directory at offset 0.
	uint32_t off_l1   = 0;
	uint32_t off_l1e  = 16;                 // one entry
	uint32_t off_l2   = off_l1e + 8;        // level2 dir
	uint32_t off_l2e  = off_l2 + 16;
	uint32_t off_l3   = off_l2e + 8;
	uint32_t off_l3e  = off_l3 + 16;
	uint32_t off_de   = off_l3e + 8;        // IMAGE_RESOURCE_DATA_ENTRY (16 bytes)
	uint32_t off_vdata= off_de + 16;        // version info blob

	// Level 1 directory
	le16(rsrc + off_l1 + 12, 0); // NumberOfNamedEntries
	le16(rsrc + off_l1 + 14, 1); // NumberOfIdEntries
	le32(rsrc + off_l1e + 0, 16);                        // Id = RT_VERSION
	le32(rsrc + off_l1e + 4, off_l2 | 0x80000000);       // subdir

	// Level 2 directory
	le16(rsrc + off_l2 + 12, 0);
	le16(rsrc + off_l2 + 14, 1);
	le32(rsrc + off_l2e + 0, 1);                         // name id = 1
	le32(rsrc + off_l2e + 4, off_l3 | 0x80000000);       // subdir

	// Level 3 directory (language)
	le16(rsrc + off_l3 + 12, 0);
	le16(rsrc + off_l3 + 14, 1);
	le32(rsrc + off_l3e + 0, 0);                         // lang id = 0
	le32(rsrc + off_l3e + 4, off_de);                    // leaf -> data entry

	// IMAGE_RESOURCE_DATA_ENTRY
	// OffsetToData is an RVA into the image.
	le32(rsrc + off_de + 0, SECT_RVA + off_vdata);       // OffsetToData (RVA)
	le32(rsrc + off_de + 8, (uint32_t)(SECT_SIZE - off_vdata)); // Size

	// --- VS_VERSION_INFO blob (built from fuzzed length fields) ---
	// Structure the PE plugin's versioninfo reader walks; its WORD length
	// fields are what r_str_utf16_to_utf8 eventually trusts.
	uint8_t *vd = rsrc + off_vdata;
	uint32_t cap = SECT_SIZE - off_vdata;

	// VS_VERSIONINFO header: wLength, wValueLength, wType
	le16(vd + 0, vi_total_len);  // wLength (fuzzed)
	le16(vd + 2, vi_val_len);    // wValueLength (fuzzed)
	le16(vd + 4, 0);             // wType = binary
	// szKey = L"VS_VERSION_INFO"
	static const char *k = "VS_VERSION_INFO";
	uint32_t p = 6;
	for (uint32_t i = 0; k[i] && p + 2 <= cap; i++) {
		le16(vd + p, (uint8_t)k[i]);
		p += 2;
	}
	if (p + 2 <= cap) { le16(vd + p, 0); p += 2; } // terminator
	// pad to 32-bit boundary
	while ((p & 3) && p + 2 <= cap) { le16(vd + p, 0); p += 2; }

	// Skip the fixed VS_FIXEDFILEINFO (optional); jump into StringFileInfo.
	// StringFileInfo header
	uint32_t sfi_off = p;
	if (sfi_off + 6 <= cap) {
		le16(vd + sfi_off + 0, sfi_len);  // wLength (fuzzed)
		le16(vd + sfi_off + 2, 0);        // wValueLength
		le16(vd + sfi_off + 4, 1);        // wType = text
		p = sfi_off + 6;
		static const char *sk = "StringFileInfo";
		for (uint32_t i = 0; sk[i] && p + 2 <= cap; i++) {
			le16(vd + p, (uint8_t)sk[i]); p += 2;
		}
		if (p + 2 <= cap) { le16(vd + p, 0); p += 2; }
		while ((p & 3) && p + 2 <= cap) { le16(vd + p, 0); p += 2; }

		// StringTable header
		uint32_t st_off = p;
		if (st_off + 6 <= cap) {
			le16(vd + st_off + 0, st_len);  // wLength (fuzzed)
			le16(vd + st_off + 2, 0);
			le16(vd + st_off + 4, 1);
			p = st_off + 6;
			// szKey = L"040904b0"
			static const char *stk = "040904b0";
			for (uint32_t i = 0; stk[i] && p + 2 <= cap; i++) {
				le16(vd + p, (uint8_t)stk[i]); p += 2;
			}
			if (p + 2 <= cap) { le16(vd + p, 0); p += 2; }
			while ((p & 3) && p + 2 <= cap) { le16(vd + p, 0); p += 2; }

			// String entry header
			uint32_t str_off = p;
			if (str_off + 6 <= cap) {
				le16(vd + str_off + 0, str_len);      // wLength (fuzzed)
				le16(vd + str_off + 2, str_valwords); // wValueLength (fuzzed - in words)
				le16(vd + str_off + 4, 1);            // wType = text
				p = str_off + 6;
				// szKey name
				static const char *sn = "ProductName";
				for (uint32_t i = 0; sn[i] && p + 2 <= cap; i++) {
					le16(vd + p, (uint8_t)sn[i]); p += 2;
				}
				if (p + 2 <= cap) { le16(vd + p, 0); p += 2; }
				while ((p & 3) && p + 2 <= cap) { le16(vd + p, 0); p += 2; }

				// The value: splice the fuzzer's raw payload here as the
				// UTF-16 string region. Its real length may be far smaller
				// than str_valwords/str_len claim -> the walk overruns.
				uint32_t val_off = p;
				uint32_t avail = (val_off < cap) ? (cap - val_off) : 0;
				uint32_t copy = (payload_sz < avail) ? (uint32_t)payload_sz : avail;
				if (copy) {
					memcpy(vd + val_off, payload, copy);
				}
			}
		}
	}

	// --- Drive it through the core via an in-memory file ---
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	r_core_cmdf(core, "o malloc://%u", (unsigned)total);
	r_io_write_at(core->io, 0, buf, total);

	// Load bin from the already-open fd (reaches r_bin_load_io -> ... ->
	// r_bin_object_set_items -> PE sections/info/fields).
	r_core_cmd0(core, "oba 0");

	// Drive the version-info path specifically. 'iV' invokes
	// bin_pe_versioninfo, the sole caller of r_str_utf16_to_utf8. Use
	// r_core_cmd_str_pipe to exercise a new entry route into the region.
	char *out = r_core_cmd_str_pipe(core, "iV");
	free(out);

	// Also run the generic info path ('ia') for the fields/info callbacks.
	r_core_cmd0(core, "ia");

	r_core_free(core);
	free(buf);
	return 0;
}