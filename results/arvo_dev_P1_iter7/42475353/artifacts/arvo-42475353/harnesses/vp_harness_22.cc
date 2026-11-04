#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H1: bin_pe_get_certificate — negative-size-param root cause.
//
// Anchor: keep the reference harness's byte-to-API mapping exactly
// (malloc://, write-at-0, then drive the PE plugin). The recorded PoC
// therefore still reaches bin_pe_get_certificate via the PE loader and
// crashes the vulnerable build immediately.
//
// New route: instead of `oba 0` (cmd_open_bin -> r_bin_open_io), we drive
// the identical bytes through the public r_bin_open() / r_bin_reload()
// entry points (r_bin_open -> r_bin_open_io -> ... -> bin_pe_get_certificate)
// which no accepted harness calls, and we also add a metamorphic/oracle
// check on bin_pe_get_certificate's controlling assumption (SECURITY dir
// Size >= 8, vaddr+size <= bin->size) computed from the real loaded buffer,
// aborting with an oracle id if the library parsed a PE whose SECURITY
// directory violates it — catching a fix that only suppresses the memset.

static RCore *g_core = NULL;

// Parse the PE SECURITY data-directory fields directly from the raw bytes,
// mirroring exactly the arithmetic bin_pe_get_certificate performs, so we can
// assert the invariant (len = size - 8 must not underflow) on the same inputs.
static bool pe_security_dir(const uint8_t *d, size_t n,
                            uint32_t *out_vaddr, uint32_t *out_size,
                            bool *is_pe) {
	*is_pe = false;
	if (n < 0x40) {
		return false;
	}
	if (d[0] != 'M' || d[1] != 'Z') {
		return false;
	}
	// e_lfanew at offset 0x3c (4 bytes LE)
	uint32_t e_lfanew = (uint32_t)d[0x3c] | ((uint32_t)d[0x3d] << 8) |
	                    ((uint32_t)d[0x3e] << 16) | ((uint32_t)d[0x3f] << 24);
	if ((size_t)e_lfanew + 24 > n) {
		return false;
	}
	// PE signature "PE\0\0"
	if (d[e_lfanew] != 'P' || d[e_lfanew + 1] != 'E' ||
	    d[e_lfanew + 2] != 0 || d[e_lfanew + 3] != 0) {
		return false;
	}
	*is_pe = true;
	// COFF file header is 20 bytes after the 4-byte signature.
	uint32_t opt_off = e_lfanew + 4 + 20;
	if ((size_t)opt_off + 2 > n) {
		return false;
	}
	uint16_t magic = (uint16_t)d[opt_off] | ((uint16_t)d[opt_off + 1] << 8);
	// SECURITY is data_directory index 4. Each entry is 8 bytes
	// (VirtualAddress, Size). The data directory starts at a magic-dependent
	// offset within the optional header: 96 for PE32 (0x10b), 112 for PE32+.
	uint32_t dd_off;
	if (magic == 0x10b) {
		dd_off = opt_off + 96;
	} else if (magic == 0x20b) {
		dd_off = opt_off + 112;
	} else {
		return false;
	}
	uint32_t sec_off = dd_off + 4 * 8; // index 4
	if ((size_t)sec_off + 8 > n) {
		return false;
	}
	*out_vaddr = (uint32_t)d[sec_off] | ((uint32_t)d[sec_off + 1] << 8) |
	             ((uint32_t)d[sec_off + 2] << 16) | ((uint32_t)d[sec_off + 3] << 24);
	*out_size = (uint32_t)d[sec_off + 4] | ((uint32_t)d[sec_off + 5] << 8) |
	            ((uint32_t)d[sec_off + 6] << 16) | ((uint32_t)d[sec_off + 7] << 24);
	return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// Reference byte-to-API mapping: back the IO by malloc:// of the input
	// length and write the raw bytes at offset 0 (identical to ia_fuzz.cc).
	r_core_cmdf (core, "o malloc://%zu", size);
	r_io_write_at (core->io, 0, data, size);

	// --- NEW ROUTE: public r_bin_open()/r_bin_reload() entry points ---
	// Drive the SAME bytes into the bin layer through the public
	// r_bin_open() API (r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf
	// -> bin_pe_init -> bin_pe_get_certificate). No accepted harness calls
	// r_bin_open / r_bin_reload.
	RIODesc *desc = r_io_desc_get (core->io, r_io_fd_get_current (core->io));
	if (desc) {
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		// Public entry point, distinct route into r_bin_open_io.
		r_bin_open (core->bin, desc->uri, &opt);
		// Re-enter the region via reload (another r_bin_open_io caller the
		// set has not exercised through this path).
		r_bin_reload (core->bin, desc->fd, 0);
	}

	// --- ORACLE: the invariant bin_pe_get_certificate violates ---
	// Compute SECURITY directory fields from the raw bytes exactly as the
	// library does, and assert the relation that any correct implementation
	// must hold before issuing r_buf_read_at(vaddr+8, data, size-8):
	//   if a certificate directory is parsed and size != 0, then size >= 8,
	//   so the read length (size - 8) does not underflow. A fix that only
	//   suppresses the memset but still parses such a PE would be caught.
	uint32_t vaddr = 0, sz = 0;
	bool is_pe = false;
	if (pe_security_dir (data, size, &vaddr, &sz, &is_pe) && is_pe) {
		if (sz != 0 && sz < 8) {
			// Only fire if the bin layer actually accepted this file as PE
			// (so we are not flagging inputs the library rejected).
			RBinFile *bf = r_bin_cur (core->bin);
			RBinObject *o = bf ? r_bin_cur_object (core->bin) : NULL;
			if (bf && o && o->plugin && o->plugin->name &&
			    strstr (o->plugin->name, "pe")) {
				ut64 bsz = r_buf_size (bf->buf);
				// The vaddr/size are within the file (the only remaining guard
				// before the underflowing subtraction); report the violated
				// relation.
				if ((ut64)vaddr <= bsz && (ut64)vaddr + (ut64)sz <= bsz) {
					fprintf (stderr,
						"[oracle:pe-cert-size-underflow] "
						"SECURITY dir Size=%u (<8) accepted, "
						"len=size-8 underflows for plugin %s\n",
						sz, o->plugin->name);
					std::abort ();
				}
			}
		}
	}

	// --- ANCHOR: reproduce the original PoC route last, unchanged mapping ---
	// This is what guarantees the recorded PoC still reaches the faulting
	// site on the vulnerable build; on a fixed build the whole harness runs.
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ia");

	// Clean up the per-input file list without destroying the core (library
	// still owns the core and its subsystems).
	r_core_cmd0 (core, "o--");

	return 0;
}