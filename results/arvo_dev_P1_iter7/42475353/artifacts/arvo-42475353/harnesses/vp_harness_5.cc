#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: pdb7_parse sibling.
// Root cause: a file-derived count/size is handed to r_buf_read without the
// callee validating a sane (non-negative) length. In the PE path the SECURITY
// directory Size underflows to a huge/negative size_t. In the PDB7 path
// pdb7_parse computes num_root_index_pages from the file-controlled root_size
// and page_size and passes 4 * num_root_index_pages to r_buf_read; a crafted
// root_size / page_size can drive that length out of range into the same
// unhardened r_buf_read.
//
// Route: open the fuzzer buffer as a PDB via the public PDB load command
// ("idp") after mapping it in-memory with malloc://, which no accepted harness
// does. We emit a valid PDB7 signature then splice the fuzzer-owned bytes into
// the page_size / alloc_tbl_ptr / num_file_pages / root_size / reserved fields,
// so the fuzzer starts inside the right dialect and owns the two integers that
// drive count_pages.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// PDB7 signature as used by the library: "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0"
	static const char PDB7_SIG[] =
		"Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0";
	const size_t sig_len = sizeof (PDB7_SIG) - 1; // 32 bytes

	// Header layout after signature: five little-endian int32 fields
	//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	// Give the fuzzer full control over page_size and root_size (the two that
	// drive count_pages / num_root_index_pages); carve them from the input.
	uint32_t page_size = 0x1000;
	uint32_t alloc_tbl_ptr = 0;
	uint32_t num_file_pages = 0;
	uint32_t root_size = 0;
	uint32_t reserved = 0;

	if (size >= 4)  memcpy (&page_size,      data + 0,  4);
	if (size >= 8)  memcpy (&root_size,      data + 4,  4);
	if (size >= 12) memcpy (&num_file_pages, data + 8,  4);
	if (size >= 16) memcpy (&alloc_tbl_ptr,  data + 12, 4);
	if (size >= 20) memcpy (&reserved,       data + 16, 4);

	// The payload (remaining fuzz bytes) becomes the body that r_buf_read will
	// try to consume for root_index_pages etc.; let mutations shape it.
	const uint8_t *payload = (size > 20) ? data + 20 : data;
	size_t payload_len = (size > 20) ? size - 20 : 0;

	// Assemble the PDB container in memory.
	size_t hdr_len = sig_len + 20;
	size_t total = hdr_len + payload_len;
	uint8_t *buf = (uint8_t *) malloc (total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy (buf, PDB7_SIG, sig_len);
	memcpy (buf + sig_len + 0,  &page_size,      4);
	memcpy (buf + sig_len + 4,  &alloc_tbl_ptr,  4);
	memcpy (buf + sig_len + 8,  &num_file_pages, 4);
	memcpy (buf + sig_len + 12, &root_size,      4);
	memcpy (buf + sig_len + 16, &reserved,       4);
	if (payload_len) {
		memcpy (buf + hdr_len, payload, payload_len);
	}

	// Map it in-memory and write the crafted PDB bytes.
	r_core_cmdf (core, "o malloc://%d", (int) total);
	r_io_write_at (core->io, 0, buf, total);
	free (buf);

	// Drive the PDB parser via the public idp command. This is the new route:
	// it reaches pdb7_parse -> r_buf_read along a path no accepted harness
	// takes. The fuzzer-owned root_size/page_size push num_root_index_pages
	// (and thus 4 * num_root_index_pages) out of range.
	r_core_cmd0 (core, "idp");

	// Also exercise the anchored PE route from the same mapped bytes so that on
	// the fixed build (where the PE crash is gone) execution still flows and the
	// fuzzer can explore the PDB route from here.
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ia");

	// Tidy the per-input bin/io state without tearing down the shared core.
	r_core_cmd0 (core, "o-*");

	return 0;
}