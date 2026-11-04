#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Walk a directory tree a bounded distance, driving the same parsed catalog
// state through hfs_dir_open_meta / tsk_fs_dir_* (a route the reference
// harness's tsk_fs_fls does not take the same way), to surface sibling
// out-of-bounds reads in the catalog B-tree traversal reached from a
// different public entry point.
static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
    if (fs == nullptr || depth <= 0)
        return;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr)
        return;

    size_t cnt = tsk_fs_dir_getsize(dir);
    if (cnt > 256)
        cnt = 256;

    for (size_t i = 0; i < cnt; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr)
            continue;

        // Touch attribute metadata (another consumer of catalog records).
        if (f->meta != nullptr) {
            int nattr = tsk_fs_file_attr_getsize(f);
            if (nattr > 32)
                nattr = 32;
            for (int a = 0; a < nattr; ++a) {
                (void) tsk_fs_file_attr_get_idx(f, a);
            }

            TSK_INUM_T child = f->meta->addr;
            int is_dir = (f->meta->type == TSK_FS_META_TYPE_DIR);
            const char *nm = (f->name != nullptr) ? f->name->name : nullptr;
            int dotdot = (nm != nullptr &&
                          (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0));

            tsk_fs_file_close(f);

            if (is_dir && !dotdot && child != inum) {
                explore_dir(fs, child, depth - 1);
            }
            continue;
        }

        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: feed the raw PoC bytes to the real public API exactly as
    // the reference harness does. No re-encoding, no prefix consumption. ---
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Same byte-to-API mapping as the reference harness: whole buffer as the
    // image, autodetect dispatch which funnels HFS/HFS+ into hfs_open ->
    // hfs_find_highest_inum -> hfs_cat_traverse. This also exercises the
    // HFS-wrapped HFS+ recursion branch inside hfs_open (H4) when the bytes
    // present an HFS MDB whose drEmbedSigWord is HFSPLUS/HFSX, because
    // hfs_open re-opens itself at the computed embedded offset.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // EXPLORE: drive the same parsed catalog state through directory
        // enumeration (hfs_dir_open_meta / tsk_fs_dir_*) -- a distinct route
        // into hfs_cat_traverse via catalog lookups rather than the
        // highest-inum scan that already found the recorded crash.
        explore_dir(fs, fs->root_inum, 4);

        fs->close(fs);
    }

    // EXPLORE (H4): the HFS wrapper embeds an HFS+ volume at an offset
    // computed from wrapper fields; attempt a second open at carved,
    // attacker-controlled byte offsets so the detection dispatcher re-enters
    // hfs_open at a different base, exercising the same unchecked
    // nodesize/offset catalog traversal through a different gate. We re-open
    // a fresh image each time so no library-owned object is reused.
    if (size >= 8) {
        // Carve candidate embedded offsets from the first bytes; give the
        // fuzzer the whole range (do not clamp to "safe" values).
        uint32_t o0 = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        TSK_OFF_T off = (TSK_OFF_T)(o0 % (size + 1));

        TSK_IMG_INFO *img2 = mem_open(data, size);
        if (img2 != nullptr) {
            TSK_FS_INFO *fs2 =
                tsk_fs_open_img(img2, off, TSK_FS_TYPE_DETECT);
            if (fs2 != nullptr) {
                explore_dir(fs2, fs2->root_inum, 2);
                fs2->close(fs2);
            }
            img2->close(img2);
        }
    }

    img->close(img);
    return 0;
}