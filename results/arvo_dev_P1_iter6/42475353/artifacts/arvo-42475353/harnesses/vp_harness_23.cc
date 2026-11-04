#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: pdb7_parse. Drive a crafted PDB7 container through the PDB loader so that
// root_size/page_size (file-controlled) feed a negative/huge length into
// r_buf_read, the same root-cause class as bin_pe_get_certificate's `size - 8`.
//
// We open the fuzz bytes as an in-memory file and point r2's PDB parser at it
// via the "idp" command family (r_core_cmd0 "idp <file>"). This is a NEW route:
// no accepted harness touches the PDB path; the PE siblings all go through
// r_bin_open_io/oba. We still keep the reference harness's byte->API mapping
// (whole buffer written at 0 into a malloc:// file) so the PoC remains a valid
// seed, but we additionally splice a valid PDB7 header so the fuzzer starts
// inside the PDB dialect.

// "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0" -- PDB7 signature (32 bytes)
static const char PDB7_SIG[32] = {
	'M','i','c','r','o','s','o','f','t',' ','C','/','C','+','+',' ',
	'M','S','F',' ','7','.','0','0','\r','\n','\x1a','D','S','\0','\0','\0'
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// --- Build a PDB7 container in-harness and splice fuzz-controlled fields. ---
	// Layout after the 32-byte signature:
	//   int page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	// We let the fuzzer own page_size and root_size (the two fields that drive
	// num_root_index_pages = count_pages(count_pages(root_size,page_size)*4,
	// page_size) and the subsequent 4*num_root_index_pages r_buf_read length).
	// Give libFuzzer the whole 32-bit range for those fields -- do not clamp.

	// Carve controlling fields from the front of the fuzz input.
	int32_t page_size = 0x1000;
	int32_t root_size = 0;
	if (size >= 4) {
		memcpy (&page_size, data, 4);
	}
	if (size >= 8) {
		memcpy (&root_size, data + 4, 4);
	}
	int32_t alloc_tbl_ptr = 0;
	int32_t num_file_pages = 0;
	int32_t reserved = 0;

	// Remaining fuzz bytes become the PDB body (the pages r_buf_read will chew).
	const uint8_t *body = (size > 8) ? data + 8 : NULL;
	size_t body_len = (size > 8) ? size - 8 : 0;

	size_t hdr = sizeof (PDB7_SIG) + 5 * sizeof (int32_t);
	size_t pdb_len = hdr + body_len;
	uint8_t *pdb = (uint8_t *) malloc (pdb_len ? pdb_len : 1);
	if (!pdb) {
		return 0;
	}
	{
		size_t off = 0;
		memcpy (pdb + off, PDB7_SIG, sizeof (PDB7_SIG));
		off += sizeof (PDB7_SIG);
		memcpy (pdb + off, &page_size, 4);       off += 4;
		memcpy (pdb + off, &alloc_tbl_ptr, 4);   off += 4;
		memcpy (pdb + off, &num_file_pages, 4);  off += 4;
		memcpy (pdb + off, &root_size, 4);       off += 4;
		memcpy (pdb + off, &reserved, 4);        off += 4;
		if (body_len) {
			memcpy (pdb + off, body, body_len);
		}
	}

	// Write the crafted PDB into a malloc:// IO file (same in-memory mapping
	// style as the reference harness, no temp files).
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", pdb_len);
	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_write_at (core->io, 0, pdb, pdb_len);

		// Point the PDB parser at this exact buffer. The PDB command reads
		// the filename from the bin.pdb config; drive it directly by name.
		// "idp <uri>" loads+parses the PDB file via the public cmd dispatch,
		// walking pdb7_parse with the fuzz-controlled root_size/page_size.
		char cmd[128];
		snprintf (cmd, sizeof (cmd), "idp %s", uri);
		r_core_cmd0 (core, cmd);

		r_io_desc_close (desc);
	}

	free (pdb);

	// --- ANCHOR: also feed the raw fuzz bytes through the PE/bin path exactly
	// the way the reference harness does, so the recorded PoC still reaches its
	// own site and the seed stays valid. This runs AFTER our new PDB route so,
	// on a fixed build where the PE crash is gone, the PDB exploration already
	// executed. ---
	{
		char mcmd[64];
		snprintf (mcmd, sizeof (mcmd), "o malloc://%zu", size);
		r_core_cmdf (core, "%s", mcmd);
		r_io_write_at (core->io, 0, data, size);
		r_core_cmd0 (core, "oba 0");
	}

	// Clean up any files/objects we opened so the core stays reusable and fast
	// across executions without leaking IO descriptors.
	r_core_cmd0 (core, "o--");

	return 0;
}