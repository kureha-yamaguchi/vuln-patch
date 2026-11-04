#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive r_str_utf16_to_utf8 through bin_pe_versioninfo.
//
// Route: load a PE/COFF image whose .rsrc section carries a VS_VERSION_INFO
// resource.  During "ia" (info/all) parsing, r_bin_object_set_items ->
// info/fields callbacks -> bin_pe_versioninfo() walk the version resource and
// call r_str_utf16_to_utf8() on a UTF-16 string whose WORD length field is
// taken from the file.  By letting the fuzzer own the resource length/offset
// words and the string region, the helper can be handed a len_src larger than
// the bytes that actually live inside the mapped buffer -- the same
// "trust a file-controlled length past the end of the buffer" assumption the
// MDMP PoC exercised, reached through a different dialect.
//
// We build a minimal but plausible MZ+PE skeleton here so the fuzzer starts
// *inside* the PE dialect, and splice the fuzz bytes into the resource/string
// region so mutations vary the controlling length words.  We never hard-code
// the PoC bytes; the raw (data,size) are also fed via malloc:// so the seeded
// MDMP PoC still reaches the shared r_bin_object_new/set_items region.

static void init_core_once() {
	// nothing persistent needed; r_core_new per call keeps state clean.
}

// Little-endian writers into a growable vector-ish buffer.
static void put16(ut8 *b, size_t off, ut16 v) {
	b[off] = v & 0xff;
	b[off + 1] = (v >> 8) & 0xff;
}
static void put32(ut8 *b, size_t off, ut32 v) {
	b[off] = v & 0xff;
	b[off + 1] = (v >> 8) & 0xff;
	b[off + 2] = (v >> 16) & 0xff;
	b[off + 3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_core_once();

	// ---- Path A: anchor. Feed the raw bytes exactly like the reference
	// harness, so the seeded MDMP PoC and its mutants still reach the
	// shared r_bin_object_new / r_bin_object_set_items region.
	{
		RCore *r = r_core_new();
		if (r) {
			r_core_cmdf(r, "o malloc://%d", (int)size);
			r_io_write_at(r->io, 0, data, size);
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "ia");
			r_core_free(r);
		}
	}

	// ---- Path B: synthesize a PE with a fuzzer-controlled version resource
	// so bin_pe_versioninfo() -> r_str_utf16_to_utf8() runs on a string whose
	// length words come straight from the fuzz input.
	//
	// Layout (all offsets are file offsets we fully control):
	//   0x000 : MZ header, e_lfanew -> 0x80
	//   0x080 : PE signature + COFF header + optional header
	//   section headers: a single ".rsrc" section mapped at RVA 0x1000
	//   0x400 : .rsrc raw data -> resource directory tree pointing at a
	//           VS_VERSION_INFO blob built out of the fuzz bytes.
	//
	// We keep the structure fixed enough that the PE plugin claims the file
	// and reaches the resource walker, but hand the fuzzer the version-info
	// length/value words and payload.

	if (size >= 8) {
		const size_t IMG_SIZE = 0x800;
		ut8 *img = (ut8 *)calloc(1, IMG_SIZE);
		if (img) {
			// DOS header
			img[0] = 'M'; img[1] = 'Z';
			put32(img, 0x3c, 0x80); // e_lfanew

			size_t pe = 0x80;
			img[pe + 0] = 'P'; img[pe + 1] = 'E'; img[pe + 2] = 0; img[pe + 3] = 0;
			// COFF header
			size_t coff = pe + 4;
			put16(img, coff + 0, 0x014c);  // Machine = i386
			put16(img, coff + 2, 1);       // NumberOfSections
			put32(img, coff + 4, 0);       // TimeDateStamp
			put32(img, coff + 8, 0);       // PointerToSymbolTable
			put32(img, coff + 12, 0);      // NumberOfSymbols
			put16(img, coff + 16, 0xE0);   // SizeOfOptionalHeader
			put16(img, coff + 18, 0x0102); // Characteristics

			// Optional header (PE32)
			size_t opt = coff + 20;
			put16(img, opt + 0, 0x010b);   // Magic PE32
			put32(img, opt + 16, 0x1000);  // AddressOfEntryPoint
			put32(img, opt + 28, 0x400000);// ImageBase
			put32(img, opt + 32, 0x1000);  // SectionAlignment
			put32(img, opt + 36, 0x200);   // FileAlignment
			put16(img, opt + 40, 4);       // MajorOSVersion
			put32(img, opt + 56, 0x2000);  // SizeOfImage
			put32(img, opt + 60, 0x400);   // SizeOfHeaders
			put16(img, opt + 68, 2);       // Subsystem
			put32(img, opt + 92, 16);      // NumberOfRvaAndSizes

			// Data directory [2] = Resource Table (index 2)
			// Data directories start at opt + 96 for PE32.
			size_t dd = opt + 96;
			put32(img, dd + 2 * 8 + 0, 0x1000); // Resource RVA
			put32(img, dd + 2 * 8 + 4, 0x400);  // Resource size

			// Section header (single ".rsrc")
			size_t sh = opt + 0xE0;
			memcpy(img + sh, ".rsrc\0\0", 7);
			put32(img, sh + 8, 0x400);   // VirtualSize
			put32(img, sh + 12, 0x1000); // VirtualAddress (RVA)
			put32(img, sh + 16, 0x400);  // SizeOfRawData
			put32(img, sh + 20, 0x400);  // PointerToRawData (file offset)
			put32(img, sh + 36, 0x40000040);

			// ---- Resource directory tree at file offset 0x400 (RVA 0x1000)
			// Minimal tree: root dir -> one named/typed entry (RT_VERSION=16)
			// -> one id entry -> one lang entry -> data entry -> version blob.
			size_t rbase = 0x400;      // file offset of .rsrc raw
			ut32 rrva = 0x1000;        // RVA of .rsrc raw
			// Root resource directory header (16 bytes), 1 id entry.
			size_t p = rbase;
			put16(img, p + 12, 0);     // NumberOfNamedEntries
			put16(img, p + 14, 1);     // NumberOfIdEntries
			// Root id entry (8 bytes) at rbase+16
			size_t e1 = rbase + 16;
			put32(img, e1 + 0, 16);                      // Type = RT_VERSION
			put32(img, e1 + 4, 0x80000000 | 0x28);       // subdir at offset 0x28

			// Type directory at rbase+0x28
			size_t d2 = rbase + 0x28;
			put16(img, d2 + 12, 0);
			put16(img, d2 + 14, 1);
			size_t e2 = d2 + 16;
			put32(img, e2 + 0, 1);                        // Name id = 1
			put32(img, e2 + 4, 0x80000000 | 0x50);        // subdir at 0x50

			// Name directory at rbase+0x50
			size_t d3 = rbase + 0x50;
			put16(img, d3 + 12, 0);
			put16(img, d3 + 14, 1);
			size_t e3 = d3 + 16;
			put32(img, e3 + 0, 0x0409);                   // Lang id
			put32(img, e3 + 4, 0x78);                     // data entry at 0x78

			// Resource data entry (16 bytes) at rbase+0x78
			size_t de = rbase + 0x78;
			// OffsetToData is an RVA; version blob sits at file 0x400+0xA0,
			// i.e. RVA 0x1000+0xA0.
			ut32 blob_off_in_rsrc = 0xA0;
			put32(img, de + 0, rrva + blob_off_in_rsrc);  // OffsetToData (RVA)
			// Carve the declared blob size from fuzz bytes -- let it overstate
			// the real remaining buffer so the version walker / utf16 reader
			// can be driven past the end.
			ut32 declared = (ut32)(data[0] | (data[1] << 8) |
			                       (data[2] << 16) | (data[3] << 24));
			put32(img, de + 4, declared);                 // Size (fuzz-owned)
			put32(img, de + 8, 0);                        // CodePage

			// ---- VS_VERSION_INFO blob, splice fuzz bytes into the length
			// words and the UTF-16 payload.
			size_t vb = rbase + blob_off_in_rsrc;
			// wLength / wValueLength / wType -- fuzzer owns these so the
			// string length can exceed the real bytes present.
			ut16 wLength = (ut16)(data[4] | (data[5] << 8));
			ut16 wValueLength = (ut16)(data[6] | (data[7] << 8));
			put16(img, vb + 0, wLength);
			put16(img, vb + 2, wValueLength);
			put16(img, vb + 4, 0); // wType (binary)
			// "VS_VERSION_INFO\0" in UTF-16LE expected by the walker.
			static const char key[] = "VS_VERSION_INFO";
			size_t kp = vb + 6;
			for (size_t i = 0; key[i] && kp + 1 < IMG_SIZE; i++) {
				img[kp] = (ut8)key[i];
				img[kp + 1] = 0;
				kp += 2;
			}
			img[kp] = 0; img[kp + 1] = 0; kp += 2; // NUL terminator

			// Append the remainder of the fuzz input as the raw value/children
			// region, so mutations drive the bytes the UTF-16 reader walks.
			size_t payload = size - 8;
			size_t avail = (kp < IMG_SIZE) ? (IMG_SIZE - kp) : 0;
			if (payload > avail) payload = avail;
			if (payload) memcpy(img + kp, data + 8, payload);

			RCore *r = r_core_new();
			if (r) {
				r_core_cmdf(r, "o malloc://%d", (int)IMG_SIZE);
				r_io_write_at(r->io, 0, img, IMG_SIZE);
				r_core_cmd0(r, "oba 0");
				// "ia" runs the full info/all parse; the version-info branch
				// inside bin_pe_versioninfo reaches r_str_utf16_to_utf8.
				r_core_cmd0(r, "ia");
				// Also explicitly request version info in case "ia" short
				// circuits before the resource walker.
				r_core_cmd0(r, "iV");
				r_core_free(r);
			}
			free(img);
		}
	}

	return 0;
}