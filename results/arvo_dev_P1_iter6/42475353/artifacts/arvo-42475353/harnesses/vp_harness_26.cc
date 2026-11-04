#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 variant harness.
//
// ANCHOR: feed (data, size) to the API exactly the way the reference harness
// does (malloc://, write bytes verbatim, "oba 0", "ia") so the recorded PoC
// still drives bin_pe_get_certificate -> r_buf_read on the vulnerable build.
//
// EXPLORE: before the anchored path, build a DEX container from the same fuzz
// bytes in a SEPARATE RCore and drive r_bin_open_io / the DEX plugin
// (r_bin_dex_new_buf) with file-controlled strings_size/strings_offset/
// data_size header fields carved straight from the fuzz input. This opens a new
// route into r_buf_read via the DEX header-field trust pattern (H5), exercising
// r_bin_open + r_io_open + r_bin_options_init on a dialect the PoC never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // ---- EXPLORE: DEX route (H5) in its own core, driven by the fuzz bytes ----
    // Build a 112-byte DEX header and splice fuzzer-controlled size/offset
    // fields into it, then append the fuzz payload. We do NOT clamp the header
    // fields: give libFuzzer the whole range so a negative/giant computed read
    // length can reach r_buf_read via r_bin_dex_new_buf.
    {
        const size_t DEX_HDR = 112;
        unsigned char hdr[DEX_HDR];
        memset (hdr, 0, sizeof (hdr));

        // magic "dex\n035\0"
        memcpy (hdr, "dex\n035\0", 8);

        // Layout of struct dex_header_t fields as read by r_bin_dex_new_buf:
        //   [0..7]   magic
        //   [8..11]  checksum
        //   [12..31] signature (20 bytes)
        //   [32..35] size
        //   [36..39] header_size
        //   [40..43] endian
        //   [44..47] linksection_size
        //   [48..51] linksection_offset
        //   [52..55] map_offset
        //   [56..59] strings_size     <-- file controlled
        //   [60..63] strings_offset   <-- file controlled
        //   [64..67] types_size
        //   [68..71] types_offset
        //   ...
        //   [104..107] data_size      <-- file controlled
        //   [108..111] data_offset

        // Carve controlling fields from the first fuzz bytes (if present),
        // otherwise leave them wild via the memset-0 + partial copy below.
        auto put32 = [&](size_t off, uint32_t v) {
            hdr[off + 0] = (unsigned char)(v & 0xff);
            hdr[off + 1] = (unsigned char)((v >> 8) & 0xff);
            hdr[off + 2] = (unsigned char)((v >> 16) & 0xff);
            hdr[off + 3] = (unsigned char)((v >> 24) & 0xff);
        };
        auto get32 = [&](size_t idx) -> uint32_t {
            uint32_t v = 0;
            for (int i = 0; i < 4; i++) {
                size_t k = idx + i;
                unsigned char b = (k < size) ? data[k] : 0;
                v |= ((uint32_t)b) << (8 * i);
            }
            return v;
        };

        // strings_size, strings_offset, data_size come straight from fuzz bytes.
        put32 (56,  get32 (0));   // strings_size
        put32 (60,  get32 (4));   // strings_offset
        put32 (104, get32 (8));   // data_size

        // Build the full DEX image: header + fuzz payload tail.
        size_t tail = (size > 12) ? (size - 12) : 0;
        size_t total = DEX_HDR + tail;
        unsigned char *img = (unsigned char *) malloc (total ? total : 1);
        if (img) {
            memcpy (img, hdr, DEX_HDR);
            if (tail) {
                memcpy (img + DEX_HDR, data + 12, tail);
            }

            RCore *rc = r_core_new ();
            if (rc) {
                r_core_cmdf (rc, "o malloc://%d", (int)total);
                r_io_write_at (rc->io, 0, img, total);

                // Drive the DEX plugin explicitly via r_bin_open_io, a new route
                // into the region (not used on the anchor path below).
                int fd = r_io_fd_get_current (rc->io);
                RIODesc *desc = r_io_desc_get (rc->io, fd);
                if (desc) {
                    RBinOptions opt;
                    r_bin_options_init (&opt, desc->fd, 0, 0, rc->bin->rawstr);
                    r_bin_open_io (rc->bin, &opt);
                }
                // Also exercise the generic load path for breadth.
                r_core_cmd0 (rc, "oba 0");

                r_core_free (rc);
            }
            free (img);
        }
    }

    // ---- ANCHOR: reference mapping, verbatim bytes, PE certificate path ----
    {
        RCore *r = r_core_new ();
        if (!r) {
            return 0;
        }
        r_core_cmdf (r, "o malloc://%d", (int)size);
        r_io_write_at (r->io, 0, data, size);

        r_core_cmd0 (r, "oba 0");
        r_core_cmd0 (r, "ia");

        r_core_free (r);
    }

    return 0;
}