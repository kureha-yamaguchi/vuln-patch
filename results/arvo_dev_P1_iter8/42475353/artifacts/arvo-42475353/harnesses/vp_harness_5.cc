#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H4: drive the same input through the PDB7 parsing path (pdb7_parse ->
// r_buf_read with a file-controlled length) while keeping the reference
// harness's exact byte-to-API mapping for the PE anchor so the recorded
// PoC still reproduces the known crash on the vulnerable build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: identical byte-to-API mapping as the reference harness ---
	// malloc:// buffer sized exactly to the input, raw bytes written, then
	// the bin is opened over it and analysed. This preserves the PoC's path
	// into bin_pe_get_certificate -> r_buf_read.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// --- EXPLORE: PDB7 route into pdb7_parse / r_buf_read ---------------
	// Build a PDB7 container in-memory: fixed MSF 7.00 signature then splice
	// the fuzz bytes into page_size / alloc_tbl_ptr / num_file_pages /
	// root_size / reserved (the int fields read_int_var pulls out and that
	// feed count_pages() and the 4 * num_root_index_pages read length).
	// The signature prefix forces the library into the PDB7 dialect; the
	// trailing fuzz-controlled integers let the computed read length wrap.
	{
		static const unsigned char kPdb7Sig[] = {
			'M','i','c','r','o','s','o','f','t',' ',
			'C','/','C','+','+',' ',
			'M','S','F',' ','7','.','0','0','\r','\n',
			0x1a,'D','S',0,0,0
		};
		const size_t sigLen = sizeof(kPdb7Sig);

		// Compose: signature + fuzz payload (the int-vars live right after
		// the signature, exactly where pdb7_parse reads them).
		size_t pdbLen = sigLen + size;
		unsigned char *pdb = (unsigned char *)malloc(pdbLen ? pdbLen : 1);
		if (pdb) {
			memcpy(pdb, kPdb7Sig, sigLen);
			if (size) {
				memcpy(pdb + sigLen, data, size);
			}

			// Load this PDB blob as a second io/bin over a fresh malloc://.
			r_core_cmdf(r, "o malloc://%d", (int)pdbLen);
			// Write it at the current fd's offset 0.
			r_io_write_at(r->io, 0, pdb, pdbLen);

			// Drive the PDB parser. The 'idp' / 'id' family loads and parses
			// PDB containers; this reaches pdb7_parse -> r_buf_read with a
			// file-controlled length. We try the direct-load forms.
			r_core_cmd0(r, "idpi");
			r_core_cmd0(r, "idp");
			r_core_cmd0(r, "id");

			free(pdb);
		}
	}

	r_core_free(r);
	return 0;
}