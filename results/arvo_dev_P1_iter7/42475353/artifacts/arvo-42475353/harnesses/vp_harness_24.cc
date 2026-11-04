#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive a synthesized PE32+ (Magic 0x20b) image through r_bin_open_io so
// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate runs and the
// file-controlled SECURITY directory Size (1..7) underflows into r_buf_read.
// The anchor (reference harness byte->API mapping) is preserved first so the
// recorded PoC still reaches the known site; the PE32+ route is the new path.

static void write_le16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void write_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: exact reference-harness byte->API mapping ----
	// Keeps the recorded PoC valid as a seed and lets it hit the known site.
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

	// ---- EXPLORE: synthesize a PE32+ (64-bit) container from the fuzz bytes ----
	// The fuzzer owns the SECURITY directory Size/VirtualAddress fields.
	// We build a valid-enough PE32+ so bin_pe_init_hdr succeeds and
	// bin_pe_get_certificate executes with attacker-controlled size.

	// Layout:
	//  0x00 DOS header (MZ), e_lfanew at 0x3c
	//  0x80 PE signature "PE\0\0"
	//  0x84 COFF file header (20 bytes), Machine=AMD64, NumberOfSections,
	//       SizeOfOptionalHeader
	//  0x98 Optional header PE32+ (Magic 0x20b) with 16 data directories
	//  data directories include SECURITY (index 4)
	const uint32_t e_lfanew = 0x80;
	const uint32_t pe_sig_off = e_lfanew;
	const uint32_t coff_off = pe_sig_off + 4;        // 0x84
	const uint32_t opt_off = coff_off + 20;          // 0x98
	// PE32+ optional header: 24-byte fixed + windows-specific fields.
	// Up to NumberOfRvaAndSizes we need offset of data directories.
	// For PE32+ the data directory starts at opt_off + 112.
	const uint32_t datadir_off = opt_off + 112;
	const uint32_t num_rva = 16;
	const uint32_t opt_size = 112 + num_rva * 8;     // SizeOfOptionalHeader
	const uint32_t hdr_total = datadir_off + num_rva * 8;

	// Carve controlling fields from fuzz input. Give the fuzzer full range.
	uint32_t sec_size = 0;
	uint32_t sec_vaddr = 0;
	if (size >= 8) {
		sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
		           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
		sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
		            ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
	} else {
		// bias into the vulnerable 1..7 window when input is tiny
		sec_size = size ? (1 + (data[0] % 7)) : 3;
		sec_vaddr = hdr_total;
	}

	// Remaining fuzz bytes become the file body / cert region.
	size_t body_len = (size > 8) ? (size - 8) : 0;
	const uint8_t *body = (size > 8) ? (data + 8) : NULL;

	// Total image size: header + body, with room for the certificate payload.
	size_t img_len = hdr_total;
	if (img_len < 0x400) img_len = 0x400;
	img_len += body_len;
	if (img_len < 64) img_len = 64;

	uint8_t *img = (uint8_t *)calloc(1, img_len + 64);
	if (!img) {
		return 0;
	}

	// DOS header
	img[0] = 'M';
	img[1] = 'Z';
	write_le32(img + 0x3c, e_lfanew);

	// PE signature
	img[pe_sig_off + 0] = 'P';
	img[pe_sig_off + 1] = 'E';
	img[pe_sig_off + 2] = 0;
	img[pe_sig_off + 3] = 0;

	// COFF file header
	write_le16(img + coff_off + 0, 0x8664);      // Machine = AMD64
	write_le16(img + coff_off + 2, 1);           // NumberOfSections
	write_le32(img + coff_off + 4, 0);           // TimeDateStamp
	write_le32(img + coff_off + 8, 0);           // PointerToSymbolTable
	write_le32(img + coff_off + 12, 0);          // NumberOfSymbols
	write_le16(img + coff_off + 16, (uint16_t)opt_size); // SizeOfOptionalHeader
	write_le16(img + coff_off + 18, 0x022);      // Characteristics (executable)

	// Optional header PE32+
	write_le16(img + opt_off + 0, 0x20b);        // Magic = PE32+
	img[opt_off + 2] = 1;                         // MajorLinkerVersion
	img[opt_off + 3] = 0;                         // MinorLinkerVersion
	write_le32(img + opt_off + 16, 0x1000);       // AddressOfEntryPoint
	// ImageBase (8 bytes at +24), SectionAlignment/FileAlignment etc left 0/default
	write_le32(img + opt_off + 32, 0x1000);       // SectionAlignment
	write_le32(img + opt_off + 36, 0x200);        // FileAlignment
	write_le32(img + opt_off + 56, (uint32_t)img_len); // SizeOfImage
	write_le32(img + opt_off + 60, hdr_total);    // SizeOfHeaders
	write_le32(img + opt_off + 108, num_rva);     // NumberOfRvaAndSizes

	// Data directories: index 4 = SECURITY (attacker-controlled).
	// Each entry is {VirtualAddress, Size} (8 bytes).
	const uint32_t sec_idx = 4;
	write_le32(img + datadir_off + sec_idx * 8 + 0, sec_vaddr);
	write_le32(img + datadir_off + sec_idx * 8 + 4, sec_size);

	// Splice fuzz body into the file after the headers (where the cert lives).
	if (body && body_len) {
		size_t dst = hdr_total;
		if (dst + body_len > img_len) {
			body_len = img_len - dst;
		}
		if (body_len) {
			memcpy(img + dst, body, body_len);
		}
	}

	// Drive the synthesized image through r_bin_open_io directly (new route).
	RCore *core = r_core_new();
	if (core) {
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)img_len);
		RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
		if (desc) {
			r_io_write_at(core->io, 0, img, img_len);

			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
			// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
			//   -> load_buffer -> Pe64_r_bin_pe_new_buf -> bin_pe_init
			//   -> bin_pe_get_certificate -> r_buf_read_at -> r_buf_read
			r_bin_open_io(core->bin, &opt);

			r_io_desc_close(desc);
		}
		r_core_free(core);
	}

	free(img);
	return 0;
}