#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: drive the PDB7 container path (pdb7_parse) so that root_size/page_size
// derived num_root_index_pages feeds a negative/giant length into r_buf_read.
// Anchor: keep the reference harness byte->API mapping so the recorded PE PoC
// still reaches bin_pe_get_certificate -> r_buf_read exactly as before.

static const char PDB7_MAGIC[] =
    "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0"; // PDB7_SIGNATURE (32 bytes incl NUL run)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: reference harness mapping, keeps the PoC valid ----
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");   // triggers bin load -> PE cert path for the PoC
	r_core_cmd0(r, "ia");

	r_core_free(r);

	// ---- EXPLORE: build a PDB7 container and drive the PDB parse path ----
	// pdb7_parse reads a 32-byte signature, then int fields:
	//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	// num_root_pages      = count_pages(root_size, page_size)
	// num_root_index_pages= count_pages(num_root_pages*4, page_size)
	// then r_buf_read(..., 4 * num_root_index_pages)
	// Give the fuzzer full control of page_size/root_size so the computed
	// length can underflow/overflow into a negative/giant r_buf_read length.
	if (size >= 8) {
		// carve controlling fields from fuzz bytes (full range, unclamped)
		int32_t page_size;
		int32_t root_size;
		memcpy(&page_size, data, 4);
		memcpy(&root_size, data + 4, 4);

		int32_t alloc_tbl_ptr = 0;
		int32_t num_file_pages = 0;
		int32_t reserved = 0;
		if (size >= 20) {
			memcpy(&alloc_tbl_ptr, data + 8, 4);
			memcpy(&num_file_pages, data + 12, 4);
			memcpy(&reserved, data + 16, 4);
		}

		// Assemble the PDB7 header: 32-byte signature + 5 LE int fields,
		// followed by whatever payload remains from the fuzz input.
		const size_t sig_len = 32;      // PDB7_SIGNATURE_LEN
		const size_t hdr_ints = 5 * 4;  // page_size..reserved

		size_t tail = (size > 20) ? (size - 20) : 0;
		size_t total = sig_len + hdr_ints + tail;
		uint8_t *pdb = (uint8_t *)malloc(total ? total : 1);
		if (pdb) {
			memcpy(pdb, PDB7_MAGIC, sig_len);
			size_t off = sig_len;
			memcpy(pdb + off, &page_size, 4);      off += 4;
			memcpy(pdb + off, &alloc_tbl_ptr, 4);  off += 4;
			memcpy(pdb + off, &num_file_pages, 4); off += 4;
			memcpy(pdb + off, &root_size, 4);      off += 4;
			memcpy(pdb + off, &reserved, 4);       off += 4;
			if (tail) {
				memcpy(pdb + off, data + 20, tail);
			}

			RCore *r2 = r_core_new();
			if (r2) {
				r_core_cmdf(r2, "o malloc://%d", (int)total);
				r_io_write_at(r2->io, 0, pdb, total);
				// Drive PDB parsing: idpi / .idpi* exercise the PDB loader
				// which calls pdb7_parse -> r_buf_read with the computed length.
				r_core_cmd0(r2, "idp");
				r_core_cmd0(r2, "idpi");
				r_core_free(r2);
			}
			free(pdb);
		}
	}

	return 0;
}