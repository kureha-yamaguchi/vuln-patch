#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: drive a PE container with a malformed version-info resource so that
// bin_pe_versioninfo() hands a file-controlled UTF-16 length/pointer into
// r_str_utf16_to_utf8 (same unchecked-length root cause as the mdmp sections site).
//
// Anchor: keep the reference harness byte-to-API mapping (malloc://, write_at,
// oba 0) so the recorded MDMP PoC still reaches its crashing site.
// Explore: build a PE-with-version-resource scaffold in-harness, carve the
// StringFileInfo length field from the fuzz bytes (unclamped), load it through
// r_bin_load / r_core_file_open (routes not exercised by the accepted set) and
// issue the version-info command (iV) which reaches bin_pe_versioninfo.

// Minimal 32-bit PE with a .rsrc section describing a VS_VERSIONINFO resource.
// Fuzz-controlled fields are spliced in so lengths can run off the mapped data.
static size_t build_pe_versioninfo(uint8_t *out, size_t cap,
                                   const uint8_t *data, size_t size) {
	if (cap < 0x600) {
		return 0;
	}
	memset (out, 0, cap);

	// --- DOS header ---
	out[0] = 'M'; out[1] = 'Z';
	const uint32_t e_lfanew = 0x80;
	out[0x3c] = (uint8_t)(e_lfanew & 0xff);
	out[0x3d] = (uint8_t)((e_lfanew >> 8) & 0xff);

	uint8_t *pe = out + e_lfanew;
	// --- PE signature ---
	pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;

	// --- COFF file header ---
	uint8_t *coff = pe + 4;
	// Machine = 0x14c (i386)
	coff[0] = 0x4c; coff[1] = 0x01;
	// NumberOfSections = 1
	coff[2] = 0x01; coff[3] = 0x00;
	// SizeOfOptionalHeader = 0xE0 (PE32)
	coff[16] = 0xe0; coff[17] = 0x00;
	// Characteristics = EXECUTABLE_IMAGE
	coff[18] = 0x02; coff[19] = 0x01;

	// --- Optional header (PE32) ---
	uint8_t *opt = coff + 20;
	// Magic = 0x10b (PE32)
	opt[0] = 0x0b; opt[1] = 0x01;
	// SizeOfCode etc left zero
	// AddressOfEntryPoint
	opt[16] = 0x00; opt[17] = 0x10;
	// ImageBase (offset 28) = 0x400000
	opt[28] = 0x00; opt[29] = 0x00; opt[30] = 0x40; opt[31] = 0x00;
	// SectionAlignment (32) = 0x1000
	opt[32] = 0x00; opt[33] = 0x10;
	// FileAlignment (36) = 0x200
	opt[36] = 0x00; opt[37] = 0x02;
	// MajorOSVersion etc skipped
	// SizeOfImage (56) = 0x3000
	opt[56] = 0x00; opt[57] = 0x30;
	// SizeOfHeaders (60) = 0x200
	opt[60] = 0x00; opt[61] = 0x02;
	// Subsystem (68) = 2 (GUI)
	opt[68] = 0x02; opt[69] = 0x00;
	// NumberOfRvaAndSizes (92) = 16
	opt[92] = 0x10; opt[93] = 0x00;

	// Data directory [2] = Resource table.
	// Data directories begin at opt+96; each is 8 bytes.
	uint8_t *dd = opt + 96;
	const uint32_t rsrc_rva = 0x2000;
	const uint32_t rsrc_size = 0x1000;
	uint8_t *dd_rsrc = dd + 2 * 8;
	dd_rsrc[0] = (uint8_t)(rsrc_rva & 0xff);
	dd_rsrc[1] = (uint8_t)((rsrc_rva >> 8) & 0xff);
	dd_rsrc[2] = (uint8_t)((rsrc_rva >> 16) & 0xff);
	dd_rsrc[3] = (uint8_t)((rsrc_rva >> 24) & 0xff);
	dd_rsrc[4] = (uint8_t)(rsrc_size & 0xff);
	dd_rsrc[5] = (uint8_t)((rsrc_size >> 8) & 0xff);
	dd_rsrc[6] = (uint8_t)((rsrc_size >> 16) & 0xff);
	dd_rsrc[7] = (uint8_t)((rsrc_size >> 24) & 0xff);

	// --- Section header (follows optional header) ---
	uint8_t *sec = opt + 0xe0;
	memcpy (sec, ".rsrc\0\0", 8);
	const uint32_t rsrc_filoff = 0x400;
	// VirtualSize
	sec[8]  = (uint8_t)(rsrc_size & 0xff);
	sec[9]  = (uint8_t)((rsrc_size >> 8) & 0xff);
	// VirtualAddress
	sec[12] = (uint8_t)(rsrc_rva & 0xff);
	sec[13] = (uint8_t)((rsrc_rva >> 8) & 0xff);
	sec[14] = (uint8_t)((rsrc_rva >> 16) & 0xff);
	// SizeOfRawData
	sec[16] = (uint8_t)(rsrc_size & 0xff);
	sec[17] = (uint8_t)((rsrc_size >> 8) & 0xff);
	// PointerToRawData
	sec[20] = (uint8_t)(rsrc_filoff & 0xff);
	sec[21] = (uint8_t)((rsrc_filoff >> 8) & 0xff);
	// Characteristics = INITIALIZED_DATA | READ
	sec[36] = 0x40; sec[37] = 0x00; sec[38] = 0x00; sec[39] = 0x40;

	// --- Resource directory tree at file offset rsrc_filoff (RVA rsrc_rva) ---
	uint8_t *r = out + rsrc_filoff;

	// Level 1: root IMAGE_RESOURCE_DIRECTORY (16 bytes) + 1 named/id entry (8 bytes)
	// NumberOfIdEntries = 1 (offset 14)
	r[12] = 0x00; r[13] = 0x00; r[14] = 0x01; r[15] = 0x00;
	uint8_t *e1 = r + 16;
	// Type ID = 16 (RT_VERSION)
	e1[0] = 0x10; e1[1] = 0x00; e1[2] = 0x00; e1[3] = 0x00;
	// Offset to next level dir (high bit set), relative to rsrc base
	uint32_t l2_off = 0x18; // just after this entry
	uint32_t e1_off = l2_off | 0x80000000u;
	e1[4] = (uint8_t)(e1_off & 0xff);
	e1[5] = (uint8_t)((e1_off >> 8) & 0xff);
	e1[6] = (uint8_t)((e1_off >> 16) & 0xff);
	e1[7] = (uint8_t)((e1_off >> 24) & 0xff);

	// Level 2 directory at rsrc+0x18
	uint8_t *l2 = r + l2_off;
	l2[14] = 0x01; l2[15] = 0x00; // NumberOfIdEntries = 1
	uint8_t *e2 = l2 + 16;
	// Name/ID = 1
	e2[0] = 0x01; e2[1] = 0x00; e2[2] = 0x00; e2[3] = 0x00;
	uint32_t l3_off = l2_off + 0x18;
	uint32_t e2_off = l3_off | 0x80000000u;
	e2[4] = (uint8_t)(e2_off & 0xff);
	e2[5] = (uint8_t)((e2_off >> 8) & 0xff);
	e2[6] = (uint8_t)((e2_off >> 16) & 0xff);
	e2[7] = (uint8_t)((e2_off >> 24) & 0xff);

	// Level 3 directory at rsrc+l3_off
	uint8_t *l3 = r + l3_off;
	l3[14] = 0x01; l3[15] = 0x00; // NumberOfIdEntries = 1
	uint8_t *e3 = l3 + 16;
	// Language ID = 0x409
	e3[0] = 0x09; e3[1] = 0x04; e3[2] = 0x00; e3[3] = 0x00;
	uint32_t data_entry_off = l3_off + 0x18;
	// leaf: offset (high bit clear)
	e3[4] = (uint8_t)(data_entry_off & 0xff);
	e3[5] = (uint8_t)((data_entry_off >> 8) & 0xff);
	e3[6] = (uint8_t)((data_entry_off >> 16) & 0xff);
	e3[7] = (uint8_t)((data_entry_off >> 24) & 0xff);

	// IMAGE_RESOURCE_DATA_ENTRY at rsrc+data_entry_off (16 bytes)
	uint8_t *de = r + data_entry_off;
	uint32_t ver_data_off = data_entry_off + 0x20;
	uint32_t ver_data_rva = rsrc_rva + ver_data_off;
	// OffsetToData (RVA)
	de[0] = (uint8_t)(ver_data_rva & 0xff);
	de[1] = (uint8_t)((ver_data_rva >> 8) & 0xff);
	de[2] = (uint8_t)((ver_data_rva >> 16) & 0xff);
	de[3] = (uint8_t)((ver_data_rva >> 24) & 0xff);

	// --- Carve the attacker-controlled version-block length from fuzz bytes ---
	// This is the field that drives the UTF-16 length assumption; give libFuzzer
	// the whole range (do not clamp to the real data extent).
	uint16_t ver_len = 0xFFFF;
	uint16_t val_len = 0xFFFF;
	if (size >= 2) {
		ver_len = (uint16_t)(data[0] | (data[1] << 8));
	}
	if (size >= 4) {
		val_len = (uint16_t)(data[2] | (data[3] << 8));
	}

	// DataSize of the resource leaf -- also fuzz-influenced so the mapped
	// extent and the claimed version length can diverge.
	uint32_t de_size = ver_len;
	de[4] = (uint8_t)(de_size & 0xff);
	de[5] = (uint8_t)((de_size >> 8) & 0xff);
	de[6] = (uint8_t)((de_size >> 16) & 0xff);
	de[7] = (uint8_t)((de_size >> 24) & 0xff);

	// --- VS_VERSIONINFO blob at rsrc+ver_data_off ---
	// Layout: WORD wLength; WORD wValueLength; WORD wType; WCHAR szKey[...]="VS_VERSION_INFO"
	uint8_t *vi = r + ver_data_off;
	// wLength = fuzz-controlled (unchecked against mapped size)
	vi[0] = (uint8_t)(ver_len & 0xff);
	vi[1] = (uint8_t)((ver_len >> 8) & 0xff);
	// wValueLength = fuzz-controlled
	vi[2] = (uint8_t)(val_len & 0xff);
	vi[3] = (uint8_t)((val_len >> 8) & 0xff);
	// wType = 0 (binary)
	vi[4] = 0x00; vi[5] = 0x00;
	// szKey = "VS_VERSION_INFO" as UTF-16LE
	const char *key = "VS_VERSION_INFO";
	size_t kpos = 6;
	for (size_t i = 0; key[i]; i++) {
		vi[kpos++] = (uint8_t)key[i];
		vi[kpos++] = 0x00;
	}
	vi[kpos++] = 0x00; vi[kpos++] = 0x00; // NUL terminator

	// Splice remaining fuzz payload into the body of the version block so the
	// UTF-16 string walkers have mutated (and possibly out-of-range-claimed) data.
	size_t body_off = ver_data_off + kpos;
	size_t body_cap = (rsrc_filoff + rsrc_size > body_off)
		? (rsrc_filoff + rsrc_size - (rsrc_filoff + body_off - rsrc_filoff))
		: 0;
	// recompute simply: available space until end of buffer region we own
	size_t abs_body = rsrc_filoff + body_off;
	size_t room = (cap > abs_body) ? (cap - abs_body) : 0;
	size_t payload_off = (size > 4) ? 4 : size;
	size_t payload_len = (size > payload_off) ? (size - payload_off) : 0;
	if (payload_len > room) {
		payload_len = room;
	}
	if (payload_len && room) {
		memcpy (out + abs_body, data + payload_off, payload_len);
	}
	(void) body_cap;

	// total size: cover through the resource section raw data
	size_t total = rsrc_filoff + rsrc_size;
	if (total > cap) {
		total = cap;
	}
	return total;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// -------- Anchor: reference-harness byte-to-API mapping (MDMP PoC path) --------
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int)size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			// info analysis -- drives r_bin_object_set_items -> sections for mdmp
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	// -------- Explore: PE version-info route into bin_pe_versioninfo --------
	// Build a PE container in-harness with a fuzz-controlled version resource
	// length, load it through r_bin_load / r_core_file_open (routes not in the
	// accepted set), then issue iV / iVj which reach bin_pe_versioninfo ->
	// r_str_utf16_to_utf8 along a different dialect than the PoC.
	{
		const size_t PE_CAP = 0x1400;
		uint8_t *pe = (uint8_t *) malloc (PE_CAP);
		if (pe) {
			size_t pe_size = build_pe_versioninfo (pe, PE_CAP, data, size);
			if (pe_size) {
				RCore *r = r_core_new ();
				if (r) {
					r_core_cmdf (r, "o malloc://%d", (int)pe_size);
					r_io_write_at (r->io, 0, pe, pe_size);
					r_core_cmd0 (r, "oba 0");
					// Explicitly force bin to re-parse via the public bin loader.
					if (r->bin && r->io) {
						int fd = r_io_fd_get_current (r->io);
						if (fd >= 0) {
							// r_bin_load: public entry not exercised by the set.
							r_bin_load (r->bin, NULL, 0, 0, 0, fd, r->bin->rawstr);
						}
					}
					// Version-info command: triggers bin_pe_versioninfo.
					r_core_cmd0 (r, "iV");
					r_core_cmd0 (r, "iVj");
					// Broad info sweep in case resource parsing is lazy.
					r_core_cmd0 (r, "i*");
					r_core_free (r);
				}
			}
			free (pe);
		}
	}

	return 0;
}