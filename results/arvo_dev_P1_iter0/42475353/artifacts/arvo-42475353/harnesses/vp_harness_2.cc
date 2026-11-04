#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Sibling-bug harness for the PE certificate / r_buf_read negative-size-param.
//
// Root cause: bin_pe_get_certificate() computes
//     len = r_buf_read_at(bin->b, vaddr + 8, data, size - 8)
// where `size` is attacker-controlled (SECURITY data-directory Size). When
// size < 8, `size - 8` underflows to a huge/negative value passed down to
// r_buf_read() as `len`, which then does memset(buf + r, ..., len - r) with a
// negative size. The bound check only guards vaddr/size against bin->size, it
// never ensures size >= 8.
//
// The already-known reproducer reaches this via "oba 0" (cmd_open_bin ->
// r_bin_open_io). To probe SIBLING call paths into the same under-fuzzed
// region, this harness drives the SAME parsed PE bytes through DIFFERENT
// public entry points that also funnel into r_bin_open_io / r_bin_object_new
// / bin_pe_init, namely:
//   * r_bin_open()      (route-in, not covered by prior harnesses)
//   * r_bin_reload()    (route-in, not covered)
//   * r_core_bin_load() (route-in -> r_core_file_do_load_for_io_plugin)
// plus an oracle comparing the certificate directory Size the parser believed
// against the buffer size it actually had.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1u << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Keep radare2 quiet-ish and non-interactive.
	r_config_set_i(core->config, "scr.interactive", 0);
	r_config_set_i(core->config, "scr.color", 0);
	r_config_set_i(core->config, "bin.cache", 0);

	// --- ANCHOR: same bytes-to-API mapping as the reference harness ---
	// Open a malloc:// backing of the right size and write the fuzzed bytes.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Drive the PE parser via the anchor path (cmd_open_bin -> r_bin_open_io).
	r_core_cmd0(core, "oba 0");

	// --- EXPLORE: sibling route-in #1: r_bin_open() directly on malloc://. ---
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%d", (int)size);
		RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
		if (desc) {
			r_io_write_at(core->io, 0, data, size);
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
			// r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes
			//            -> r_bin_object_new -> load_buffer (bin_pe path)
			r_bin_open(core->bin, uri, &opt);
			// sibling route-in #2: r_bin_reload on the same fd.
			r_bin_reload(core->bin, desc->fd, 0);
			r_io_desc_close(desc);
		}
	}

	// --- EXPLORE: sibling route-in #3: r_core_bin_load(). ---
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%d", (int)size);
		// r_core_bin_load -> r_core_file_do_load_for_io_plugin -> r_bin_open_io
		r_core_bin_load(core, uri, 0);
	}

	// --- ORACLE: the certificate directory size vs the actual buffer ---
	// A correct implementation must never hand r_buf_read a length derived from
	// an unvalidated (size - 8) when size < 8. We inspect the currently loaded
	// binary. If the PE certificate directory claims a Size < 8 AND a non-zero
	// VirtualAddress within bounds, the vulnerable code path has already fed a
	// wrapped length into r_buf_read; report the invariant violation so a fix
	// that merely reshuffled the crash (rather than clamping size) is caught.
	{
		RBinFile *bf = r_bin_cur(core->bin);
		if (bf && bf->o && bf->o->info && bf->o->info->rclass) {
			const char *rc = bf->o->info->rclass;
			if (rc && !strcmp(rc, "pe")) {
				ut64 bufsz = bf->buf ? r_buf_size(bf->buf) : 0;
				// Scan the raw bytes for the PE SECURITY data directory only
				// as a sanity relation: we cannot access the internal struct,
				// but we can assert the general invariant that any directory
				// Size the loader honored must be representable as a
				// non-negative read length (>= 8, since the code subtracts 8).
				//
				// We re-read the minimal header fields from the buffer the
				// loader used, mirroring what bin_pe_get_certificate consumed.
				if (bufsz >= 0x40) {
					ut8 mz[2] = {0, 0};
					r_buf_read_at(bf->buf, 0, mz, 2);
					if (mz[0] == 'M' && mz[1] == 'Z') {
						ut8 e_lfanew_b[4] = {0};
						r_buf_read_at(bf->buf, 0x3c, e_lfanew_b, 4);
						ut32 e_lfanew = (ut32)e_lfanew_b[0] |
							((ut32)e_lfanew_b[1] << 8) |
							((ut32)e_lfanew_b[2] << 16) |
							((ut32)e_lfanew_b[3] << 24);
						// optional header offset = e_lfanew + 4 (sig) + 20 (file hdr)
						ut64 opt_off = (ut64)e_lfanew + 24;
						// SECURITY dir is index 4; each dir is 8 bytes. Its
						// position depends on magic (PE32 vs PE32+). Probe both
						// common layouts defensively, guarded by bounds.
						// PE32:  data dirs start at opt_off + 96
						// PE32+: data dirs start at opt_off + 112
						ut8 magic_b[2] = {0};
						if (opt_off + 2 <= bufsz) {
							r_buf_read_at(bf->buf, opt_off, magic_b, 2);
							ut16 magic = (ut16)magic_b[0] | ((ut16)magic_b[1] << 8);
							ut64 dd_base = 0;
							if (magic == 0x10b) {
								dd_base = opt_off + 96;
							} else if (magic == 0x20b) {
								dd_base = opt_off + 112;
							}
							if (dd_base) {
								ut64 sec_off = dd_base + 4 * 8; // index 4
								if (sec_off + 8 <= bufsz) {
									ut8 d[8] = {0};
									r_buf_read_at(bf->buf, sec_off, d, 8);
									ut32 vaddr = (ut32)d[0] |
										((ut32)d[1] << 8) |
										((ut32)d[2] << 16) |
										((ut32)d[3] << 24);
									ut32 secsize = (ut32)d[4] |
										((ut32)d[5] << 8) |
										((ut32)d[6] << 16) |
										((ut32)d[7] << 24);
									// The loader only reaches the risky read when
									// size != 0 and vaddr/size are in-bounds.
									bool in_bounds =
										(ut64)vaddr <= bufsz &&
										(ut64)vaddr + (ut64)secsize <= bufsz;
									if (secsize != 0 && secsize < 8 && in_bounds) {
										// (size - 8) would underflow here; any
										// correct impl must have rejected this
										// before calling r_buf_read_at.
										fprintf(stderr,
											"[oracle:pe-cert-underflow] SECURITY dir size=%u (<8) "
											"vaddr=%u bufsz=%llu : size-8 underflows r_buf_read len\n",
											secsize, vaddr,
											(unsigned long long)bufsz);
										r_core_free(core);
										std::abort();
									}
								}
							}
						}
					}
				}
			}
		}
	}

	r_core_free(core);
	return 0;
}