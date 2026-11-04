#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Open an HFS filesystem from the fuzzed image, then drive the directory
// machinery (hfs_dir_open_meta -> hfs_cat_traverse), which is a DIFFERENT
// caller into hfs_cat_traverse than the hfs_find_highest_inum path that the
// known crash came through. hfs_open itself also runs hfs_find_highest_inum,
// so the anchored crash route is preserved as a seed-compatible first step.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping intact so the recorded
    // PoC remains a valid seed: the whole (data, size) buffer is the image.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Route in via the explicit HFS opener type rather than TSK_FS_TYPE_DETECT,
    // then exercise the directory traversal paths. hfs_open runs
    // hfs_find_highest_inum (the original crash route) during open; if the FS
    // opens, we additionally walk directories, reaching hfs_cat_traverse via
    // hfs_dir_open_meta / tsk_fs_dir_open_meta.
    TSK_FS_INFO *fs =
        tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_HFS_DETECT, "");

    if (fs != nullptr) {
        // Drive the catalog B-tree traversal from the directory side.
        // tsk_fs_dir_open_meta -> (hfs) dir_open_meta -> hfs_dir_open_meta
        // -> hfs_cat_traverse. This is a sibling caller of hfs_cat_traverse
        // not covered by the find_highest_inum route.
        TSK_INUM_T roots[3];
        size_t nroot = 0;
        roots[nroot++] = fs->root_inum;
        // Also probe a couple of carved inodes to diversify traversal targets.
        if (size >= 8) {
            TSK_INUM_T a = 0;
            memcpy(&a, data, sizeof(TSK_INUM_T) < 8 ? sizeof(TSK_INUM_T) : 8);
            roots[nroot++] = a % (fs->last_inum + 1);
        }
        if (size >= 16) {
            TSK_INUM_T b = 0;
            memcpy(&b, data + 8, sizeof(TSK_INUM_T) < 8 ? sizeof(TSK_INUM_T) : 8);
            roots[nroot++] = b % (fs->last_inum + 1);
        }

        for (size_t r = 0; r < nroot; ++r) {
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, roots[r]);
            if (dir == nullptr) {
                tsk_error_reset();
                continue;
            }

            size_t n = tsk_fs_dir_getsize(dir);
            // Bound the amount of work to keep the fuzzer fast while still
            // exercising per-entry metadata lookups that re-enter the catalog.
            size_t limit = n < 64 ? n : 64;
            for (size_t i = 0; i < limit; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f == nullptr) {
                    tsk_error_reset();
                    continue;
                }
                // Touch attribute metadata, which can force attribute loads
                // that read from the catalog/extents structures.
                int na = tsk_fs_file_attr_getsize(f);
                for (int ai = 0; ai < na && ai < 8; ++ai) {
                    (void) tsk_fs_file_attr_get_idx(f, ai);
                }
                tsk_fs_file_close(f);
            }

            tsk_fs_dir_close(dir);
        }

        fs->close(fs);
    } else {
        tsk_error_reset();
    }

    img->close(img);
    return 0;
}