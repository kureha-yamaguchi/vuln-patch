#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H9: bin_pe_versioninfo — reach the PE version-info print path (iV) so
// bin_pe_versioninfo walks the sdb produced while parsing a PE with a
// VS_VERSIONINFO resource structure. The same "trust the file-stated
// size/count" assumption behind bin_pe_get_certificate's size-8 underflow
// lives here in the num_version/num_stringtable/num_string counts and the
// sdb-stored lengths. We build a minimal MZ+PE scaffold in the harness so the
// fuzzer starts inside the PE dialect, splice the fuzz bytes into the
// SECURITY data-directory fields (the controlling root-cause fields) AND into
// the resource area, then drive the version-info print mode that no accepted
// harness exercises.
//
// Route novelty vs. the accepted set: this harness drives the input through
// r_core_bin_load (via "oba") and then through the "iV" (version info) print
// mode -> r_core_bin_info -> bin_pe_versioninfo, a public entry path the
// existing targets do not take (they use "ia"/"ib"/raw buffer APIs).

static void init_once() {
	// nothing global needed; r_core_new per call is how the reference harness works
}

// little-endian stores
static void w16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few bytes to carve controlling fields; keep the rest as payload.
	if (size < 16) {
		return 0;
	}

	init_once();

	// ---- Carve the controlling root-cause fields from the fuzz input ----
	// SECURITY data-directory Size: the field that underflows when 0 < Size < 8.
	// Give the fuzzer the whole 32-bit range (do NOT clamp to a safe value).
	uint32_t sec_size  = (uint32_t)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
	uint32_t sec_vaddr = (uint32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
	// Resource directory VA/size — exercised by the version-info walk.
	uint32_t rsrc_vaddr = (uint32_t)(data[8]  | (data[9] << 8)  | (data[10] << 16) | (data[11] << 24));
	uint32_t rsrc_size  = (uint32_t)(data[12] | (data[13] << 8) | (data[14] << 16) | (data[15] << 24));

	const uint8_t *payload = data + 16;
	size_t payload_len = size - 16;

	// ---- Build a minimal 32-bit PE scaffold (MZ + PE + optional hdr + 1 section) ----
	// Layout offsets:
	//   0x00  DOS header (e_magic 'MZ', e_lfanew at 0x3c)
	//   0x80  PE signature + COFF + optional header (PE32) + data directories
	//         + one section header
	// After the headers we append the fuzzer-controlled payload, which the
	// data-directory VAs can point into (so the resource/version parsers read
	// fuzzer-owned bytes).

	const uint32_t e_lfanew = 0x80;
	const uint16_t num_dirs = 16;
	const uint16_t num_sections = 1;

	// COFF header = 20 bytes; optional header (PE32) standard = 96 bytes
	// data directories = num_dirs * 8 = 128 bytes; section header = 40 bytes.
	const uint32_t coff_off   = e_lfanew + 4;     // after "PE\0\0"
	const uint32_t opt_off    = coff_off + 20;    // optional header
	const uint32_t opt_std    = 96;               // PE32 optional header (pre-dirs)
	const uint32_t dirs_off   = opt_off + opt_std;
	const uint32_t sechdr_off = dirs_off + num_dirs * 8;
	const uint32_t headers_sz = sechdr_off + 40;

	// Total file: headers + payload.
	size_t total = headers_sz + payload_len;
	if (total < headers_sz) {
		return 0; // overflow guard
	}

	uint8_t *buf = (uint8_t *)calloc (1, total);
	if (!buf) {
		return 0;
	}

	// DOS header
	buf[0] = 'M'; buf[1] = 'Z';
	w32 (buf + 0x3c, e_lfanew);

	// PE signature
	buf[e_lfanew + 0] = 'P'; buf[e_lfanew + 1] = 'E';
	buf[e_lfanew + 2] = 0;   buf[e_lfanew + 3] = 0;

	// COFF file header
	w16 (buf + coff_off + 0, 0x014c);         // Machine = i386
	w16 (buf + coff_off + 2, num_sections);   // NumberOfSections
	w32 (buf + coff_off + 4, 0);              // TimeDateStamp
	w32 (buf + coff_off + 8, 0);              // PointerToSymbolTable
	w32 (buf + coff_off + 12, 0);            // NumberOfSymbols
	w16 (buf + coff_off + 16, (uint16_t)(opt_std + num_dirs * 8)); // SizeOfOptionalHeader
	w16 (buf + coff_off + 18, 0x0102);       // Characteristics (executable)

	// Optional header (PE32)
	w16 (buf + opt_off + 0, 0x010b);          // Magic = PE32 (0x10b)
	buf[opt_off + 2] = 0;                      // MajorLinkerVersion
	buf[opt_off + 3] = 0;                      // MinorLinkerVersion
	w32 (buf + opt_off + 16, 0x1000);         // AddressOfEntryPoint
	w32 (buf + opt_off + 28, 0x00400000);     // ImageBase
	w32 (buf + opt_off + 32, 0x1000);         // SectionAlignment
	w32 (buf + opt_off + 36, 0x200);          // FileAlignment
	w32 (buf + opt_off + 56, (uint32_t)total);// SizeOfImage
	w32 (buf + opt_off + 60, headers_sz);     // SizeOfHeaders
	w16 (buf + opt_off + 68, 2);              // Subsystem
	w32 (buf + opt_off + 92, num_dirs);       // NumberOfRvaAndSizes

	// Data directories: each entry is {VirtualAddress, Size} (8 bytes).
	// Index 2 = RESOURCE, index 4 = SECURITY (per PE spec).
	const int DIR_RESOURCE = 2;
	const int DIR_SECURITY = 4;

	// RESOURCE directory -> point into the payload, fuzzer-controlled.
	w32 (buf + dirs_off + DIR_RESOURCE * 8 + 0, rsrc_vaddr);
	w32 (buf + dirs_off + DIR_RESOURCE * 8 + 4, rsrc_size);

	// SECURITY directory -> the root-cause field: size-8 underflow site.
	w32 (buf + dirs_off + DIR_SECURITY * 8 + 0, sec_vaddr);
	w32 (buf + dirs_off + DIR_SECURITY * 8 + 4, sec_size);

	// One section header named ".rsrc" that spans headers->EOF so RVAs resolve.
	memcpy (buf + sechdr_off, ".rsrc\0\0", 7);
	w32 (buf + sechdr_off + 8,  (uint32_t)total);     // VirtualSize
	w32 (buf + sechdr_off + 12, headers_sz);          // VirtualAddress
	w32 (buf + sechdr_off + 16, (uint32_t)payload_len);// SizeOfRawData
	w32 (buf + sechdr_off + 20, headers_sz);          // PointerToRawData
	w32 (buf + sechdr_off + 36, 0x40000040);          // Characteristics

	// Splice the fuzzer payload after headers (resource/version structures live here).
	if (payload_len) {
		memcpy (buf + headers_sz, payload, payload_len);
	}

	// ---- Drive the PE through the core, then the version-info print path ----
	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	// Open an in-memory buffer and write our crafted PE into it.
	r_core_cmdf (core, "o malloc://%zu", total);
	r_io_write_at (core->io, 0, buf, total);

	// Load bin from the current io (this takes r_bin_open_io -> ... -> bin_pe_init,
	// which includes bin_pe_get_certificate: the anchored root-cause site).
	r_core_cmd0 (core, "oba 0");

	// NEW ROUTE: version-info print mode. This reaches bin_pe_versioninfo,
	// the parallel sibling site (H9) that no accepted harness exercises.
	// Drive it in several print modes so the fuzzer explores both the plain
	// and JSON walkers of the sdb-stored version/stringtable/string counts.
	r_core_cmd0 (core, "iV");
	r_core_cmd0 (core, "iVj");
	// Also touch the generic info/resource print paths that feed the same sdb.
	r_core_cmd0 (core, "iR");
	r_core_cmd0 (core, "ii");

	r_core_free (core);
	free (buf);
	return 0;
}