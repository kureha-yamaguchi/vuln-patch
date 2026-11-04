#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Sibling route into the hfs_cat_traverse crash region.
//
// The known crash enters via:
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
//     -> hfs_find_highest_inum -> hfs_cat_traverse
//
// Here we instead reach tsk_fs_open_img_decrypt through its OTHER caller,
// tsk_fs_open_vol_decrypt (via the public tsk_fs_open_vol wrapper), by first
// parsing the fuzzed bytes as a volume system and opening a filesystem from a
// discovered partition. This drives the SAME bytes through the volume-system
// detection path and a partition-relative offset into hfs_open, exercising
// tsk_cat_traverse along a route the known harnesses do not take.
//
// We keep the reference harness's bytes-to-API mapping: the whole (data,size)
// buffer is handed verbatim to mem_open(), so the recorded PoC remains a valid
// seed. Only the subsequent call graph diverges.

static void try_fs_at_offset(TSK_IMG_INFO *img, TSK_OFF_T byte_off) {
    // Direct image route at an alternate offset (keeps anchor reachable even
    // when no volume system is present).
    TSK_FS_INFO *fs = tsk_fs_open_img(img, byte_off, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive a little deeper to vary coverage on the fixed build.
        tsk_fs_dir_open_meta(fs, fs->root_inum);
        fs->close(fs);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Carve one offset hint from the first bytes so mutations can steer the
    // partition/filesystem start without re-encoding the image payload.
    TSK_OFF_T hint = (TSK_OFF_T)((uint32_t)data[0] |
                                 ((uint32_t)data[1] << 8) |
                                 ((uint32_t)data[2] << 16) |
                                 ((uint32_t)data[3] << 24));

    // ---- New route: volume system -> partition -> tsk_fs_open_vol_decrypt ----
    TSK_VS_INFO *vs =
        tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs != nullptr) {
        TSK_PNUM_T count = vs->part_count;
        for (TSK_PNUM_T i = 0; i < count; ++i) {
            const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, i);
            if (part == nullptr)
                continue;

            // tsk_fs_open_vol wraps tsk_fs_open_vol_decrypt, which forwards to
            // tsk_fs_open_img_decrypt with the partition's byte offset. This is
            // the sibling caller of the crash-region entry point.
            TSK_FS_INFO *fs =
                tsk_fs_open_vol(part, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Push into the catalog traversal / directory code as well.
                tsk_fs_dir_open_meta(fs, fs->root_inum);
                fs->close(fs);
            }
        }
        tsk_vs_close(vs);
    }

    // ---- Anchor: still reach hfs_cat_traverse through the image route too,
    // but at a mutation-controlled offset so the PoC seed remains effective
    // and the fixed build can explore nearby offsets. ----
    try_fs_at_offset(img, 0);

    // Clamp the hint to a sane range relative to the image size to keep the
    // alternate-offset probe inside the mapped region most of the time.
    if (img->size > 0) {
        TSK_OFF_T alt = hint;
        if (alt < 0)
            alt = -alt;
        alt %= (img->size + 1);
        if (alt != 0)
            try_fs_at_offset(img, alt);
    }

    img->close(img);
    return 0;
}