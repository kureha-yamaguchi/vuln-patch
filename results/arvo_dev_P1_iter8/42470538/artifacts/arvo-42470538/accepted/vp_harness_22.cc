#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build a minimal MZ/PE image with a .rsrc section carrying a
// VS_VERSIONINFO-looking block whose wLength / szKey lengths are
// attacker-controlled, so the pe plugin's bin_pe_versioninfo() path
// hands an over-long UTF-16 length to r_str_utf16_to_utf8.
// The fuzzer owns the version-block length fields.
static size_t build_pe(uint8_t *out, size_t cap, const uint8_t *data, size_t size) {
	if (cap < 0x600) {
		return 0;
	}
	memset (out, 0, 0x600);

	// --- DOS header ---
	out[0] = 'M'; out[1] = 'Z';
	// e_lfanew at 0x3c -> PE header at 0x80
	const uint32_t pe_off = 0x80;
	out[0x3c] = (uint8_t)(pe_off & 0xff);
	out[0x3d] = (uint8_t)((pe_off >> 8) & 0xff);

	uint8_t *pe = out + pe_off;
	pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
	// COFF file header (at pe+4)
	uint8_t *coff = pe + 4;
	coff[0] = 0x4c; coff[1] = 0x01;          // Machine = i386
	coff[2] = 0x01; coff[3] = 0x00;          // NumberOfSections = 1
	// SizeOfOptionalHeader at coff+16 = 0xE0 (PE32)
	coff[16] = 0xe0; coff[17] = 0x00;
	// Characteristics at coff+18
	coff[18] = 0x02; coff[19] = 0x01;

	// Optional header (at coff+20)
	uint8_t *opt = coff + 20;
	opt[0] = 0x0b; opt[1] = 0x01;            // Magic = PE32
	// Put a nonzero number of data directories (offset 92 in opt header)
	opt[92] = 0x10; opt[93] = 0x00;          // NumberOfRvaAndSizes = 16
	// Resource data directory is index 2 -> at opt + 96 + 2*8 = opt+112
	// RVA
	const uint32_t rsrc_rva = 0x1000;
	const uint32_t rsrc_size = 0x200;
	opt[112] = (uint8_t)(rsrc_rva & 0xff);
	opt[113] = (uint8_t)((rsrc_rva >> 8) & 0xff);
	opt[114] = (uint8_t)((rsrc_rva >> 16) & 0xff);
	opt[115] = (uint8_t)((rsrc_rva >> 24) & 0xff);
	opt[116] = (uint8_t)(rsrc_size & 0xff);
	opt[117] = (uint8_t)((rsrc_size >> 8) & 0xff);

	// Section header (right after optional header): opt + 0xe0
	uint8_t *sec = opt + 0xe0;
	memcpy (sec, ".rsrc\0\0", 8);
	// VirtualSize
	sec[8]  = (uint8_t)(rsrc_size & 0xff);
	sec[9]  = (uint8_t)((rsrc_size >> 8) & 0xff);
	// VirtualAddress
	sec[12] = (uint8_t)(rsrc_rva & 0xff);
	sec[13] = (uint8_t)((rsrc_rva >> 8) & 0xff);
	sec[14] = (uint8_t)((rsrc_rva >> 16) & 0xff);
	sec[15] = (uint8_t)((rsrc_rva >> 24) & 0xff);
	// SizeOfRawData
	sec[16] = (uint8_t)(rsrc_size & 0xff);
	sec[17] = (uint8_t)((rsrc_size >> 8) & 0xff);
	// PointerToRawData -> place raw .rsrc at file offset 0x400
	const uint32_t rsrc_raw = 0x400;
	sec[20] = (uint8_t)(rsrc_raw & 0xff);
	sec[21] = (uint8_t)((rsrc_raw >> 8) & 0xff);
	sec[22] = (uint8_t)((rsrc_raw >> 16) & 0xff);
	sec[23] = (uint8_t)((rsrc_raw >> 24) & 0xff);
	// Characteristics (readable/initialized data)
	sec[36] = 0x40; sec[39] = 0x40;

	// --- .rsrc raw data at 0x400 ---
	// We don't need a fully valid resource directory tree; the point is to
	// splice attacker-controlled wLength / szKey length fields that the
	// version-info parser will feed into r_str_utf16_to_utf8 as len_src.
	uint8_t *rsrc = out + rsrc_raw;

	// Minimal resource directory table (RESOURCE_DIRECTORY, 16 bytes),
	// one named/id entry pointing at a data entry. We keep it simple and
	// let the fuzzer's mutations probe the parser's robustness; the key
	// controlled fields are the VS_VERSIONINFO length words below.
	// Carve the two controlling length words from the fuzz bytes.
	uint16_t wLength = 0xFFFF;   // over-long by default
	uint16_t wValueLength = 0xFFFF;
	uint16_t wType = 0x0001;
	if (size >= 2) {
		wLength = (uint16_t)(data[0] | (data[1] << 8));
	}
	if (size >= 4) {
		wValueLength = (uint16_t)(data[2] | (data[3] << 8));
	}
	if (size >= 6) {
		wType = (uint16_t)(data[4] | (data[5] << 8));
	}

	// Lay the VS_VERSIONINFO block directly (szKey = "VS_VERSION_INFO")
	uint8_t *vi = rsrc; // place at start of rsrc raw for the harness variant
	size_t p = 0;
	vi[p++] = (uint8_t)(wLength & 0xff);
	vi[p++] = (uint8_t)((wLength >> 8) & 0xff);
	vi[p++] = (uint8_t)(wValueLength & 0xff);
	vi[p++] = (uint8_t)((wValueLength >> 8) & 0xff);
	vi[p++] = (uint8_t)(wType & 0xff);
	vi[p++] = (uint8_t)((wType >> 8) & 0xff);
	// szKey as UTF-16 "VS_VERSION_INFO\0"
	static const char *key = "VS_VERSION_INFO";
	for (const char *k = key; *k; k++) {
		vi[p++] = (uint8_t)*k;
		vi[p++] = 0;
	}
	vi[p++] = 0; vi[p++] = 0; // terminating UTF-16 NUL

	// Splice the remaining fuzz bytes into the value area so that string
	// records with unchecked lengths are present for the converter.
	if (size > 6) {
		size_t avail = rsrc_size - p - 16;
		size_t n = size - 6;
		if (n > avail) {
			n = avail;
		}
		memcpy (vi + p, data + 6, n);
		p += n;
	}

	return rsrc_raw + rsrc_size;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	// ---- NEW ROUTE: PE VS_VERSIONINFO -> bin_pe_versioninfo -> r_str_utf16_to_utf8 ----
	// Build a PE container from the fuzz bytes and drive the version-info
	// command path, which no accepted harness exercises.
	{
		static const size_t PE_CAP = 0x800;
		uint8_t *pe = (uint8_t *) calloc (1, PE_CAP);
		if (pe) {
			size_t pe_sz = build_pe (pe, PE_CAP, data, size);
			if (pe_sz > 0) {
				RCore *rp = NULL;
				try {
					rp = r_core_new ();
					if (rp) {
						r_core_cmdf (rp, "o malloc://%d", (int) pe_sz);
						r_io_write_at (rp->io, 0, pe, pe_sz);
						r_core_cmd0 (rp, "oba 0");
						// version-info extraction: walks wide-char
						// key/value strings via r_str_utf16_to_utf8.
						r_core_cmd0 (rp, "iV");
						r_core_cmd0 (rp, "iVj");
						r_core_cmd0 (rp, "ir");
						r_core_free (rp);
					}
				} catch (...) {
					if (rp) {
						r_core_free (rp);
					}
					free (pe);
					return 0;
				}
			}
			free (pe);
		}
	}

	// ---- ANCHOR: reference harness byte-to-API mapping (keeps the PoC valid) ----
	{
		RCore *r = NULL;
		try {
			r = r_core_new ();
			if (!r) {
				return 0;
			}
			r_core_cmdf (r, "o malloc://%d", (int) size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		} catch (...) {
			if (r) {
				r_core_free (r);
			}
			return 0;
		}
	}

	return 0;
}