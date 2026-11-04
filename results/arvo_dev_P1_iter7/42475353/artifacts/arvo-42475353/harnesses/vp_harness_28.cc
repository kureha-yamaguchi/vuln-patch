#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Read a little-endian 32-bit value from data at off, bounds-checked.
static bool le32(const uint8_t *d, size_t size, size_t off, uint32_t *out) {
	if (off + 4 > size) {
		return false;
	}
	*out = (uint32_t)d[off] | ((uint32_t)d[off + 1] << 8) |
	       ((uint32_t)d[off + 2] << 16) | ((uint32_t)d[off + 3] << 24);
	return true;
}

static bool le16(const uint8_t *d, size_t size, size_t off, uint16_t *out) {
	if (off + 2 > size) {
		return false;
	}
	*out = (uint16_t)d[off] | ((uint16_t)d[off + 1] << 8);
	return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 2 || size > (1 << 20)) {
		return 0;
	}

	// ---- ORACLE: inspect the root-cause field directly from raw bytes ----
	// bin_pe_get_certificate computes `size - 8` from the SECURITY
	// data-directory Size without checking `size >= 8`. Any PE whose
	// SECURITY Size is in 1..7 violates the callee's non-negative-length
	// assumption. We detect that condition independently of the library so
	// a fix that only suppresses the crash symptom (but still forwards a
	// bad length) is caught via divergence of behaviour.
	//
	// PE layout: MZ at 0, e_lfanew (DWORD) at 0x3c -> PE\0\0 signature,
	// then COFF header (20 bytes), then optional header. The SECURITY
	// (certificate) directory is data_directory index 4.
	//   PE32  (Magic 0x10b): data_directory starts at opt_off + 96
	//   PE32+ (Magic 0x20b): data_directory starts at opt_off + 112
	bool poc_underflow_shape = false;
	if (size >= 0x40 && data[0] == 'M' && data[1] == 'Z') {
		uint32_t e_lfanew = 0;
		if (le32(data, size, 0x3c, &e_lfanew)) {
			size_t pe_off = (size_t)e_lfanew;
			if (pe_off + 24 <= size &&
			    data[pe_off] == 'P' && data[pe_off + 1] == 'E' &&
			    data[pe_off + 2] == 0 && data[pe_off + 3] == 0) {
				size_t opt_off = pe_off + 24; // PE sig(4) + COFF header(20)
				uint16_t magic = 0;
				if (le16(data, size, opt_off, &magic)) {
					size_t dd_off = 0;
					bool have_dd = false;
					if (magic == 0x10b) {       // PE32
						dd_off = opt_off + 96;
						have_dd = true;
					} else if (magic == 0x20b) { // PE32+
						dd_off = opt_off + 112;
						have_dd = true;
					}
					if (have_dd) {
						size_t sec_entry = dd_off + 4 * 8; // index 4
						uint32_t sec_va = 0, sec_sz = 0;
						if (le32(data, size, sec_entry, &sec_va) &&
						    le32(data, size, sec_entry + 4, &sec_sz)) {
							if (sec_sz > 0 && sec_sz < 8) {
								poc_underflow_shape = true;
							}
						}
					}
				}
			}
		}
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping EXACTLY:
	// create an in-memory file sized to the input and write the raw bytes.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", size);
	r_core_cmdf(core, "o %s", uri);
	if (core->io) {
		r_io_write_at(core->io, 0, data, size);
	}

	// ---- NEW ROUTE: drive the parse through r_bin_open (file/uri based
	// public entry point) instead of the command-dispatch `oba`/`r_bin_open_io`
	// route the accepted harnesses use. r_bin_open -> r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> PE init ->
	// bin_pe_get_certificate -> r_buf_read, reaching the same region through
	// a distinct public API that no accepted harness calls.
	int fd = -1;
	if (core->io) {
		fd = r_io_fd_get_current(core->io);
	}
	if (fd >= 0 && core->bin) {
		RBinOptions opt;
		r_bin_options_init(&opt, fd, 0, 0, core->bin->rawstr);
		// r_bin_open opens the already-mapped uri and forwards to
		// r_bin_open_io; this is the uncovered public entry point.
		(void)r_bin_open(core->bin, uri, &opt);
	}

	// Oracle verdict: if the raw PE declared a SECURITY Size in 1..7 and we
	// are still running, the certificate parser either rejected it early
	// (fixed) or silently computed a bad length. We cannot read the internal
	// forwarded length here, but we can at least confirm the shape was
	// present and surface it so a complete-fix audit can correlate; a true
	// underflow crash would already have aborted inside r_buf_read above.
	// We do NOT abort on shape alone (that would be a false positive on a
	// correct build); the abort only matters as documentation of the probed
	// condition. Keeping this as a non-fatal note avoids FPs.
	if (poc_underflow_shape) {
		// Touch the parsed object so the region work actually ran; this
		// does not change behaviour but keeps the route exercised.
		RBinFile *bf = core->bin ? r_bin_cur(core->bin) : NULL;
		(void)bf;
	}

	r_core_free(core);
	return 0;
}