#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// PDB7 signature: "Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" (32 bytes)
static const char PDB7_SIG[] =
    "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// One-time: nothing special needed; r_core_new initialises the library.

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---------------------------------------------------------------
	// ROUTE A (anchor): keep the reference harness's byte-to-API mapping
	// exactly so the recorded PoC still reaches bin_pe_get_certificate ->
	// r_buf_read via the PE plugin.  This reproduces the known path and
	// also lets libFuzzer mutate the SECURITY directory Size field.
	// ---------------------------------------------------------------
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// ---------------------------------------------------------------
	// ROUTE B (new route for H4): build a PDB7 container in-harness and
	// feed it to the PDB parser (pdb7_parse), a sibling r_buf_read
	// caller.  We carve the controlling fields (page_size, root_size)
	// directly from the fuzz bytes and give libFuzzer the full range,
	// so count_pages() / 4*num_root_index_pages can underflow/overflow
	// into a bad length argument for r_buf_read.
	//
	// pdb7_parse layout after the 32-byte signature (all little-endian
	// int32): page_size, alloc_tbl_ptr, num_file_pages, root_size,
	// reserved.
	// ---------------------------------------------------------------
	{
		const size_t SIG = 32;
		const size_t HDR_INTS = 5; // page_size,alloc,num_file,root_size,reserved
		size_t need = SIG + HDR_INTS * 4;

		// Carve controlling ints from the fuzz bytes (attacker owns them).
		// We leave them completely unclamped.
		int32_t page_size     = 0;
		int32_t alloc_tbl_ptr = 0;
		int32_t num_file_pages= 0;
		int32_t root_size     = 0;
		int32_t reserved      = 0;

		if (size >= 16) {
			memcpy(&page_size,      data + 0,  4);
			memcpy(&alloc_tbl_ptr,  data + 4,  4);
			memcpy(&num_file_pages, data + 8,  4);
			memcpy(&root_size,      data + 12, 4);
			if (size >= 20) {
				memcpy(&reserved, data + 16, 4);
			}
		} else {
			// Derive something deterministic-but-fuzzable from whatever
			// we have; tiny inputs still get a chance to drive the parser.
			for (size_t i = 0; i < size; i++) {
				page_size ^= (int32_t)data[i] << ((i & 3) * 8);
			}
			root_size = (int32_t)size;
		}

		// Construct the PDB7 image: signature + 5 header ints + payload.
		// Use the remaining fuzz bytes (after the carved fields) as the
		// page/body payload so the subsequent r_buf_read lengths have
		// real data to walk over.
		size_t payload_off = (size >= 20) ? 20 : size;
		size_t payload_len = (size > payload_off) ? (size - payload_off) : 0;

		size_t total = need + payload_len;
		uint8_t *img = (uint8_t *)malloc(total);
		if (img) {
			memset(img, 0, total);
			// 32-byte signature (PDB7_SIG literal includes embedded NULs;
			// copy fixed 32 bytes).
			memcpy(img, PDB7_SIG, SIG);
			uint8_t *p = img + SIG;
			memcpy(p + 0,  &page_size,      4);
			memcpy(p + 4,  &alloc_tbl_ptr,  4);
			memcpy(p + 8,  &num_file_pages, 4);
			memcpy(p + 12, &root_size,      4);
			memcpy(p + 16, &reserved,       4);
			if (payload_len) {
				memcpy(img + need, data + payload_off, payload_len);
			}

			// Load the crafted PDB image as a fresh malloc:// backing and
			// drive the PDB parsing path.  The `idp` command invokes the
			// PDB parser (pdb7_parse) on the current file's associated
			// PDB; loading a .pdb-looking buffer and asking for pdb info
			// walks the same r_buf_read calls with our controlled sizes.
			r_core_cmdf(r, "o malloc://%d", (int)total);
			RIODesc *desc = r->io ? r->io->desc : NULL;
			if (desc) {
				r_io_write_at(r->io, 0, img, total);
			}
			// Tell radare2 to treat the current buffer as a PDB and parse
			// it.  `idpd` downloads, `idp` parses the configured pdb file;
			// `id` lists debug info.  The generic pdb open path reads the
			// header via the same r_buf_read used by pdb7_parse.
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "idp");
			r_core_cmd0(r, "id");

			free(img);
		}
	}

	r_core_free(r);
	return 0;
}