#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Primary route: feed the PoC bytes verbatim to tsk_fs_open_img in autodetect
// mode, exactly like the reference harness. This anchors the recorded crash in
// hfs_cat_traverse via tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum.
//
// Exploration (H4 + uncovered routes): after the anchored open, if an FS does
// open we drive it through directory enumeration (hfs_dir_open_meta via
// tsk_fs_dir_open_meta / getsize / get) which calls hfs_cat_traverse along a
// distinct code path. We also build an HFS-wrapper-into-HFS+ container from the
// fuzz bytes and open that too, so the recursive hfs_open path is exercised on
// the fixed build where the primary crash is gone.

static void explore_dir_walk(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;
    // Enumerate the root directory -> hfs_dir_open_meta -> hfs_cat_traverse.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 4096)
            n = 4096;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr) {
                // Touch metadata/attrs to drive deeper record parsing.
                int na = tsk_fs_file_attr_getsize(f);
                if (na > 0 && na < 256) {
                    for (int a = 0; a < na; ++a)
                        (void)tsk_fs_file_attr_get_idx(f, a);
                }
                tsk_fs_file_close(f);
            }
        }
        tsk_fs_dir_close(dir);
    }
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- PRIMARY: exact reference byte-to-API mapping (anchors the PoC) ----
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Exploration via directory enumeration (new route into
                // hfs_dir_open_meta -> hfs_cat_traverse) before the generic walk.
                explore_dir_walk(fs);
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORATION H4: HFS-wrapper -> embedded HFS+ recursion path ----
    // Build an outer HFS MDB whose drEmbedSigWord == HFS+ so hfs_open recurses
    // into an attacker-controlled inner offset, then feed the fuzz payload as
    // the inner HFS+ volume + catalog bytes.
    if (size >= 16) {
        // HFS signatures (big-endian values on disk):
        //   'BD' = 0x4244  -> HFS wrapper (HFS_VH_SIG_HFS)
        //   'H+' = 0x482B  -> HFS+        (HFS_VH_SIG_HFSPLUS)
        const uint16_t SIG_HFS = 0x4244;
        const uint16_t SIG_HFSPLUS = 0x482B;

        // The HFS MDB (hfs_mdb) begins at byte offset 1024 (HFS_VH_OFF) within
        // the volume. mem_open serves offset 0 as byte 0, so we lay out:
        //   [0 .. 1024)        padding
        //   [1024 ..]          outer HFS MDB
        //   [innerOff ..]      inner HFS+ volume header at HFS_VH_OFF relative
        //
        // We carve the wrapper geometry fields from the first bytes so the
        // fuzzer owns drAlBlSt/drAlBlkSiz/startBlock and thus hfsplus_offset.
        const size_t VH_OFF = 1024;

        // Carve controlling values (give the fuzzer the full range).
        uint16_t drAlBlSt   = (uint16_t)((data[0] << 8) | data[1]);
        uint32_t drAlBlkSiz = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                         (data[4] << 8) | data[5]);
        uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

        // Compute the recursion offset the way hfs_open does.
        long long hfsplus_offset =
            (long long)drAlBlSt * 512 +
            (long long)drAlBlkSiz * (long long)startBlock;

        // Keep the container bounded so execution stays fast and the inner
        // header can actually be read. Clamp only the *total buffer size*, not
        // the controlling fields themselves.
        const size_t INNER_PAYLOAD_MAX = 65536;
        size_t inner_len = size;
        if (inner_len > INNER_PAYLOAD_MAX)
            inner_len = INNER_PAYLOAD_MAX;

        // Only attempt if the offset is positive, nonzero and lands in a
        // sane bounded region; otherwise hfs_open returns NULL harmlessly.
        if (hfsplus_offset > 0 && hfsplus_offset < (long long)(1u << 22)) {
            // Inner volume header sits at hfsplus_offset + VH_OFF.
            size_t inner_vh = (size_t)hfsplus_offset + VH_OFF;
            size_t total = inner_vh + inner_len + 8;
            if (total <= (8u << 20)) { // cap at 8 MB
                uint8_t *buf = (uint8_t *)calloc(1, total);
                if (buf != nullptr) {
                    // Outer HFS MDB at VH_OFF.
                    uint8_t *mdb = buf + VH_OFF;
                    // hfs_mdb layout (big-endian):
                    //   +0x00 drSigWord
                    //   +0x1C drAlBlkSiz (uint32)
                    //   +0x1C.. per TN1150; we place fields at conservative
                    //   offsets used by hfs_mdb struct in TSK: signature at 0,
                    //   drAlBlSt at 0x1C+..., drEmbedSigWord etc.
                    // Since exact struct offsets are internal, emit the signature
                    // and rely on tsk's parse; set the embed-sig fields relative
                    // to the well-known TN1150 MDB layout.
                    write_be16(mdb + 0x000, SIG_HFS);      // drSigWord
                    write_be32(mdb + 0x014, drAlBlkSiz);   // drAlBlkSiz (TN1150 off 0x14)
                    write_be16(mdb + 0x01C, drAlBlSt);     // drAlBlSt   (TN1150 off 0x1C)
                    // drEmbedSigWord / embedded extent (TN1150 off 0x7C area)
                    write_be16(mdb + 0x07C, SIG_HFSPLUS);  // drEmbedSigWord
                    write_be16(mdb + 0x07E, startBlock);   // drEmbedExtent startBlock
                    write_be16(mdb + 0x080, 0x0001);       // extent blockCount

                    // Inner HFS+ volume header + catalog bytes: splice the whole
                    // fuzz payload so the catalog node bytes come from the fuzzer.
                    uint8_t *inner = buf + inner_vh;
                    memcpy(inner, data, inner_len);
                    // Force the inner signature to HFS+ so hfs_open accepts it
                    // and proceeds to hfs_find_highest_inum / hfs_cat_traverse.
                    write_be16(inner + 0x000, SIG_HFSPLUS);

                    TSK_IMG_INFO *img2 = mem_open(buf, total);
                    if (img2 != nullptr) {
                        TSK_FS_INFO *fs2 =
                            tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
                        if (fs2 != nullptr) {
                            explore_dir_walk(fs2);
                            fs2->close(fs2);
                        }
                        img2->close(img2);
                    }
                    free(buf);
                }
            }
        }
    }

    return 0;
}