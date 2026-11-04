#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: drive a PE32+ (64-bit, optional header magic 0x20b) image through the
// file-load path so Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate
// executes the 64-bit template copy and computes `size - 8` on the SECURITY
// data-directory with Size in 1..7.
//
// Keep the reference harness's exact byte-to-API mapping for the main input
// (o malloc://, write_at, oba 0, ia) so the recorded PoC still triggers, then
// additionally splice a crafted PE32+ container carved from the fuzz bytes and
// load it through a second malloc:// to open the 64-bit route.

static void run_payload(const uint8_t *buf, size_t len) {
	RCore *r = r_core_new();
	if (!r) {
		return;
	}
	r_core_cmdf(r, "o malloc://%d", (int)len);
	r_io_write_at(r->io, 0, buf, len);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- Anchor: feed the raw bytes exactly as the reference harness does ----
	run_payload(data, size);

	// ---- Explore H2: build a PE32+ container around fuzz-controlled fields ----
	// We need at least a few bytes to carve the SECURITY directory Size/VA.
	if (size < 4) {
		return 0;
	}

	// SECURITY data-directory fields carved from the fuzz input (unclamped).
	uint32_t sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
	uint32_t sec_vaddr = (uint32_t)data[2] | ((uint32_t)data[3] << 8);

	// Layout offsets.
	const size_t off_dos = 0;
	const size_t off_nt = 0x80;          // e_lfanew points here
	// PE signature (4) + IMAGE_FILE_HEADER (20) + optional header.
	const size_t off_file_hdr = off_nt + 4;
	const size_t off_opt_hdr = off_file_hdr + 20;
	// PE32+ optional header is larger; include room for >=6 data directories.
	// Standard fields up to DataDirectory for PE32+ begin at offset 112.
	const size_t opt_hdr_dd_off = 112;   // where IMAGE_DATA_DIRECTORY[] starts
	// SECURITY is index 4 -> byte offset 4 * 8 = 32 into the directory array.
	const size_t sec_dir_off = off_opt_hdr + opt_hdr_dd_off + 4 * 8;

	// Total image size: enough to cover the header + a tail area addressed by
	// the (fuzz-controlled) vaddr. Append the fuzz payload as the file tail so
	// the vaddr bound-check can pass for small vaddr values.
	size_t header_end = sec_dir_off + 8 /* this directory entry */ + 16 /* slack */;
	size_t total = header_end + size + 256;
	if (total > (1u << 20)) {
		total = (1u << 20);
	}
	uint8_t *img = (uint8_t *)calloc(1, total);
	if (!img) {
		return 0;
	}

	// DOS header.
	img[off_dos + 0] = 'M';
	img[off_dos + 1] = 'Z';
	// e_lfanew at offset 0x3c -> off_nt.
	img[0x3c] = (uint8_t)(off_nt & 0xff);
	img[0x3d] = (uint8_t)((off_nt >> 8) & 0xff);
	img[0x3e] = (uint8_t)((off_nt >> 16) & 0xff);
	img[0x3f] = (uint8_t)((off_nt >> 24) & 0xff);

	// NT signature "PE\0\0".
	img[off_nt + 0] = 'P';
	img[off_nt + 1] = 'E';
	img[off_nt + 2] = 0;
	img[off_nt + 3] = 0;

	// IMAGE_FILE_HEADER.
	// Machine = IMAGE_FILE_MACHINE_AMD64 (0x8664).
	img[off_file_hdr + 0] = 0x64;
	img[off_file_hdr + 1] = 0x86;
	// NumberOfSections = 0.
	img[off_file_hdr + 2] = 0;
	img[off_file_hdr + 3] = 0;
	// SizeOfOptionalHeader (offset 16) -> cover through the data directories.
	uint16_t size_opt = (uint16_t)(opt_hdr_dd_off + 6 * 8);
	img[off_file_hdr + 16] = (uint8_t)(size_opt & 0xff);
	img[off_file_hdr + 17] = (uint8_t)((size_opt >> 8) & 0xff);
	// Characteristics (offset 18): IMAGE_FILE_EXECUTABLE_IMAGE (0x0002).
	img[off_file_hdr + 18] = 0x02;
	img[off_file_hdr + 19] = 0x00;

	// Optional header: Magic = 0x020b (PE32+).
	img[off_opt_hdr + 0] = 0x0b;
	img[off_opt_hdr + 1] = 0x02;
	// NumberOfRvaAndSizes (PE32+ offset 108): set to 6 so SECURITY (idx 4) is
	// present. Offset within optional header is 108.
	img[off_opt_hdr + 108] = 6;
	img[off_opt_hdr + 109] = 0;
	img[off_opt_hdr + 110] = 0;
	img[off_opt_hdr + 111] = 0;

	// SECURITY data directory entry: VirtualAddress then Size (fuzz-controlled).
	img[sec_dir_off + 0] = (uint8_t)(sec_vaddr & 0xff);
	img[sec_dir_off + 1] = (uint8_t)((sec_vaddr >> 8) & 0xff);
	img[sec_dir_off + 2] = (uint8_t)((sec_vaddr >> 16) & 0xff);
	img[sec_dir_off + 3] = (uint8_t)((sec_vaddr >> 24) & 0xff);
	img[sec_dir_off + 4] = (uint8_t)(sec_size & 0xff);
	img[sec_dir_off + 5] = (uint8_t)((sec_size >> 8) & 0xff);
	img[sec_dir_off + 6] = (uint8_t)((sec_size >> 16) & 0xff);
	img[sec_dir_off + 7] = (uint8_t)((sec_size >> 24) & 0xff);

	// Splice remaining fuzz bytes into the tail so vaddr can reference real data.
	if (size > 4) {
		size_t avail = total - header_end;
		size_t n = size - 4;
		if (n > avail) {
			n = avail;
		}
		memcpy(img + header_end, data + 4, n);
	}

	run_payload(img, total);

	free(img);
	return 0;
}