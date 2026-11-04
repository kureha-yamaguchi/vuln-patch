#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the same malformed HFS+ catalog node structure into
// hfs_cat_traverse through the DIRECTORY-ENUMERATION entry point
// (hfs_dir_open_meta) rather than through hfs_find_highest_inum at open time.
//
// Route:
//   tsk_fs_open_img -> hfs_open (success) -> tsk_fs_dir_open_meta
//     -> hfs_dir_open_meta -> hfs_cat_traverse  (crafted index/leaf node)
//
// The reference harness goes tsk_fs_fls -> ... which also walks directories,
// but we explicitly open the HFS+ image, then drive directory-open on a
// carved inode number (not just root_inum) so the fuzzer can steer the
// catalog traversal through hfs_dir_open_meta on arbitrary CNIDs. We also
// manually iterate the directory to force record parsing inside the catalog
// B-tree node whose offset array and key lengths are not validated against
// nodesize.
//
// The bytes-to-API mapping is preserved: (data, size) is handed verbatim to
// mem_open() exactly as the reference harness does, so the recorded PoC stays
// a valid seed. The HFS_DETECT type lets hfs_open run against the raw image.

static void walk_dir(TSK_FS_INFO *fs, TSK_INUM_T addr, int depth) {
    if (depth > 2)
        return;

    // Direct route into hfs_dir_open_meta via the public dir-open API.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
    if (dir == nullptr)
        return;

    size_t n = tsk_fs_dir_getsize(dir);
    // Bound the work so each input stays fast.
    if (n > 256)
        n = 256;

    for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
        if (file == nullptr)
            continue;

        // Touch attribute parsing, another consumer of the catalog data.
        if (file->meta != nullptr) {
            int acnt = tsk_fs_file_attr_getsize(file);
            if (acnt > 0) {
                for (int a = 0; a < acnt && a < 8; ++a) {
                    (void) tsk_fs_file_attr_get_idx(file, a);
                }
            }

            // Recurse into subdirectories to reach catalog nodes keyed on
            // non-root CNIDs, driving hfs_cat_traverse down different paths.
            if (file->meta->type == TSK_FS_META_TYPE_DIR &&
                file->name != nullptr &&
                file->name->meta_addr != addr &&
                file->name->meta_addr != fs->root_inum) {
                walk_dir(fs, file->name->meta_addr, depth + 1);
            }
        }

        tsk_fs_file_close(file);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Preserve the reference harness's bytes-to-API mapping: raw image bytes.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Open specifically as HFS (DETECT) so hfs_open is exercised directly,
    // taking us through hfs_find_highest_inum -> hfs_cat_traverse at open,
    // then (on the fixed build, if that survives) into the directory route.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs != nullptr) {
        // Carve a candidate CNID from the first bytes so the fuzzer can steer
        // which catalog record/node hfs_dir_open_meta looks up. Give it the
        // full 32-bit range — do not clamp to a "safe" inode.
        uint32_t carved =
            (uint32_t) data[0] |
            ((uint32_t) data[1] << 8) |
            ((uint32_t) data[2] << 16) |
            ((uint32_t) data[3] << 24);

        // First the natural root walk (new route: manual dir iteration via
        // hfs_dir_open_meta rather than tsk_fs_fls).
        walk_dir(fs, fs->root_inum, 0);

        // Then the attacker-chosen CNID, driving hfs_cat_traverse through a
        // catalog lookup on an arbitrary key — a path the open-time
        // highest-inum traversal never exercises.
        if ((TSK_INUM_T) carved != fs->root_inum)
            walk_dir(fs, (TSK_INUM_T) carved, 0);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}