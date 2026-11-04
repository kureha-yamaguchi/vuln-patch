#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: bin_pe_get_certificate via the r_bin_open() public entry point (NOT
// cmd_open_bin / r_bin_open_io directly, and NOT the generic "o malloc://" +
// "oba 0" command path used by the reference harness).
//
// Route: construct a minimal PE32 container in the harness, splice the
// fuzzer-controlled SECURITY data-directory Size and VirtualAddress into it,
// write it to an in-memory io file, then drive it through:
//   r_bin_open() -> r_bin_open_io() -> r_bin_file_new_from_bytes()
//     -> r_bin_object_new() -> load_buffer() -> Pe32_r_bin_pe_new_buf()
//       -> bin_pe_init() -> bin_pe_get_certificate() -> r_buf_read_at -> r_buf_read
//
// The controlling fields (SECURITY Size, VirtualAddress) are carved directly
// from the fuzz bytes and handed to the library UNCLAMPED, so the fuzzer can
// drive Size < 8 (underflow) as well as any other value.

static void w32(ut8 *p, ut32 v) {
	p[0] = (ut8)(v & 0xff);
	p[1] = (ut8)((v >> 8) & 0xff);
	p[2] = (ut8)((v >> 16) & 0xff);
	p[3] = (ut8)((v >> 24) & 0xff);
}
static void w16(ut8 *p, ut16 v) {
	p[0] = (ut8)(v & 0xff);
	p[1] = (ut8)((v >> 8) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few controlling bytes up front; the rest is tail payload.
	if (size < 8) {
		return 0;
	}

	// Carve the controlling fields the vulnerable site trusts.
	ut32 sec_size  = (ut32)(data[0] | (data[1] << 8) | (data[2] << 16) | ((ut32)data[3] << 24));
	ut32 sec_vaddr = (ut32)(data[4] | (data[5] << 8) | (data[6] << 16) | ((ut32)data[7] << 24));

	// Build a minimal PE32 image. Layout:
	//   0x00  DOS header (e_magic 'MZ', e_lfanew -> PE header)
	//   0x80  PE signature + IMAGE_FILE_HEADER + IMAGE_OPTIONAL_HEADER32
	const ut32 e_lfanew = 0x80;
	const ut32 opt_magic = 0x010b; // PE32
	const ut16 num_dirs = 16;      // full data directory
	// optional header size: standard PE32 optional header up through 16 dirs.
	const ut16 opt_hdr_size = 0x60 + num_dirs * 8; // 96 + 128 = 224

	// Total image size: header region + a tail for the cert data.
	size_t tail = size; // append the raw fuzz bytes as potential cert payload
	size_t img_size = e_lfanew + 4 /*PE sig*/ + 20 /*file hdr*/ + opt_hdr_size + 64 /*slack*/ + tail;
	if (img_size < 1024) {
		img_size = 1024;
	}

	ut8 *img = (ut8 *)calloc (1, img_size);
	if (!img) {
		return 0;
	}

	// --- DOS header ---
	img[0] = 'M';
	img[1] = 'Z';
	w32 (img + 0x3c, e_lfanew); // e_lfanew

	ut8 *pe = img + e_lfanew;
	// --- PE signature ---
	pe[0] = 'P';
	pe[1] = 'E';
	pe[2] = 0;
	pe[3] = 0;

	// --- IMAGE_FILE_HEADER (20 bytes) at pe+4 ---
	ut8 *fh = pe + 4;
	w16 (fh + 0, 0x014c);          // Machine = i386
	w16 (fh + 2, 0);               // NumberOfSections = 0
	w32 (fh + 4, 0);               // TimeDateStamp
	w32 (fh + 8, 0);               // PointerToSymbolTable
	w32 (fh + 12, 0);              // NumberOfSymbols
	w16 (fh + 16, opt_hdr_size);   // SizeOfOptionalHeader
	w16 (fh + 18, 0x0102);         // Characteristics

	// --- IMAGE_OPTIONAL_HEADER32 (opt_hdr_size bytes) at pe+24 ---
	ut8 *oh = fh + 20;
	w16 (oh + 0, (ut16)opt_magic); // Magic = PE32 (0x10b)
	oh[2] = 1;                     // MajorLinkerVersion
	oh[3] = 0;                     // MinorLinkerVersion
	// most size fields can be zero for parsing to proceed
	w16 (oh + 68, 4);              // Subsystem-ish slot (harmless)
	// NumberOfRvaAndSizes at offset 92 (0x5c) in PE32 optional header
	w32 (oh + 92, num_dirs);

	// Data directory begins at optional-header offset 96 (0x60).
	// Each entry: { ut32 VirtualAddress; ut32 Size; }
	// PE_IMAGE_DIRECTORY_ENTRY_SECURITY is index 4.
	ut8 *datadir = oh + 96;
	const int SECURITY_IDX = 4;
	ut8 *sec = datadir + SECURITY_IDX * 8;
	w32 (sec + 0, sec_vaddr); // VirtualAddress (fuzzer-controlled, unclamped)
	w32 (sec + 4, sec_size);  // Size (fuzzer-controlled, unclamped -> can be <8)

	// Append the raw fuzz tail after the headers so cert data has something
	// to read, and so the fuzzer can also reshape the whole buffer.
	{
		size_t hdr_end = (size_t)(datadir - img) + num_dirs * 8;
		size_t avail = (img_size > hdr_end) ? (img_size - hdr_end) : 0;
		size_t cp = (size < avail) ? size : avail;
		if (cp) {
			memcpy (img + hdr_end, data, cp);
		}
	}

	RCore *core = r_core_new ();
	if (!core) {
		free (img);
		return 0;
	}

	// Place the constructed image into an in-memory io file.
	r_core_cmdf (core, "o malloc://%u", (unsigned)img_size);
	r_io_write_at (core->io, 0, img, img_size);

	int fd = r_io_fd_get_current (core->io);
	RIODesc *desc = r_io_desc_get (core->io, fd);
	if (desc) {
		// NEW ROUTE: go through r_bin_open() (public entry) rather than
		// cmd_open_bin / the "oba"/"ia" command path. r_bin_open() funnels
		// into r_bin_open_io() -> ... -> bin_pe_get_certificate() with the
		// unvalidated SECURITY Size we spliced in above.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		opt.pluginname = NULL;
		r_bin_open_io (core->bin, &opt);

		// Also exercise r_bin_reload() on the same fd: a distinct public
		// entry that re-drives r_bin_open_io() over the same bytes.
		r_bin_reload (core->bin, desc->fd, 0);
	}

	r_core_free (core);
	free (img);
	return 0;
}