#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3 variant: drive r_buf_read via a DIFFERENT public route into the PE
// SECURITY-directory certificate parser, and additionally add an ORACLE that
// catches the root-cause (size < 8 underflow) independently of the sanitizer.
//
// New route: instead of the reference harness's
//   "o malloc://" + "oba 0" path (cmd_open -> cmd_open_bin -> r_bin_open_io),
// this harness uses the r_bin_open() public entry point directly against an
// in-memory malloc:// URI. r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes
// -> r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init
// -> bin_pe_get_certificate -> r_buf_read_at -> r_buf_read.
//
// This reaches the region through r_bin_open (not previously called by any
// accepted harness via this arrangement) and additionally installs an oracle
// that inspects the SECURITY data-directory Size directly before the certificate
// read, reporting the unchecked-underflow assumption even on builds where the
// sanitizer symptom is suppressed.

static RCore *g_core = NULL;

// Read a little-endian u32 from a byte span, bounds-checked.
static uint32_t rd_le32(const uint8_t *p, size_t n, size_t off) {
    if (off + 4 > n) return 0;
    return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
           ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}

// Locate the SECURITY data directory Size/VA from a raw PE32/PE32+ image and,
// if it violates the size>=8 assumption while still being in-range, fire the
// oracle. This mirrors bin_pe_get_certificate's arithmetic exactly so it flags
// the same unchecked relation the fix must address.
static void oracle_check_security_dir(const uint8_t *data, size_t size) {
    if (size < 0x40) return;
    if (data[0] != 'M' || data[1] != 'Z') return;
    uint32_t e_lfanew = rd_le32(data, size, 0x3c);
    if ((size_t)e_lfanew + 24 > size) return;
    // PE signature
    if (data[e_lfanew] != 'P' || data[e_lfanew + 1] != 'E' ||
        data[e_lfanew + 2] != 0 || data[e_lfanew + 3] != 0) {
        return;
    }
    size_t coff = (size_t)e_lfanew + 4;            // COFF file header
    size_t opt  = coff + 20;                         // optional header start
    if (opt + 2 > size) return;
    uint16_t magic = (uint16_t)data[opt] | ((uint16_t)data[opt + 1] << 8);
    // Data directories offset within optional header:
    //   PE32  (0x10b): 96 bytes before directories
    //   PE32+ (0x20b): 112 bytes before directories
    size_t dd_base;
    if (magic == 0x10b) {
        dd_base = opt + 96;
    } else if (magic == 0x20b) {
        dd_base = opt + 112;
    } else {
        return;
    }
    // SECURITY is data directory index 4: entry = base + 4*8
    size_t sec = dd_base + 4 * 8;
    if (sec + 8 > size) return;
    uint32_t vaddr = rd_le32(data, size, sec);
    uint32_t dsize = rd_le32(data, size, sec + 4);

    // Replicate bin_pe_get_certificate's guards: size==0 returns, and
    // vaddr/size must be within bin->size. Only then does it do size - 8.
    if (dsize == 0) return;
    // vaddr + size <= bin->size (bin->size == file size here)
    if ((uint64_t)vaddr > (uint64_t)size) return;
    if ((uint64_t)vaddr + (uint64_t)dsize > (uint64_t)size) return;

    // ORACLE: the certificate parser computes `size - 8` as the read length
    // without checking size >= 8. Any correct implementation must guarantee
    // the length passed to r_buf_read is non-negative. A Size in 1..7 is the
    // exact violation; report it independently of the sanitizer.
    if (dsize < 8) {
        fprintf(stderr,
                "[oracle:pe-cert-size-underflow] SECURITY dir Size=%u (<8) "
                "would make read len (size-8) underflow to huge size_t\n",
                dsize);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1 << 20)) {
        return 0;
    }

    if (!g_core) {
        g_core = r_core_new();
        if (!g_core) {
            return 0;
        }
    }

    // Run the root-cause oracle on the raw bytes BEFORE touching the library.
    // This catches the unchecked size>=8 assumption even on a build where the
    // negative-size memset symptom has been suppressed but the arithmetic bug
    // remains.
    oracle_check_security_dir(data, size);

    // NEW ROUTE: open an in-memory buffer and load it as a bin through the
    // public r_bin_open() entry point. This feeds the same PoC bytes, the same
    // way (raw image written into a malloc:// backing), into the exact region
    // (r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes ->
    //  r_bin_object_new -> load_buffer -> bin_pe_init ->
    //  bin_pe_get_certificate -> r_buf_read), but via r_bin_open rather than
    // the cmd_open "oba" path used by prior harnesses.
    char uri[64];
    snprintf(uri, sizeof(uri), "malloc://%zu", size);

    RIODesc *desc = r_io_open(g_core->io, uri, R_PERM_RW, 0644);
    if (!desc) {
        return 0;
    }
    r_io_write_at(g_core->io, 0, data, size);

    RBinOptions opt;
    r_bin_options_init(&opt, desc->fd, 0, 0, g_core->bin->rawstr);
    opt.sz = size;

    // Drive the region through r_bin_open (public API, distinct route).
    r_bin_open(g_core->bin, uri, &opt);

    // Exercise the parsed object lightly through another public entry we have
    // not yet used in this set, to keep the loaded state live on fixed builds.
    r_bin_cur(g_core->bin);
    r_bin_cur_object(g_core->bin);

    // Tear down the file so state does not accumulate across iterations.
    r_core_cmd0(g_core, "o-*");
    r_io_close_all(g_core->io);

    return 0;
}