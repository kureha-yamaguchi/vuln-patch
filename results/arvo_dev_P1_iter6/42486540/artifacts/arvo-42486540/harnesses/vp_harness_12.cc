#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: hfs_find_highest_inum — reached via the anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum
//
// Byte-to-API mapping is IDENTICAL to the reference harness: the whole
// (data,size) buffer is the raw image, opened in-memory, and handed to
// tsk_fs_open_img at offset 0 with TSK_FS_TYPE_DETECT. This keeps the recorded
// PoC a valid seed (hfs_open runs during autodetection and calls
// hfs_find_highest_inum -> hfs_cat_traverse unconditionally).
//
// Exploration beyond the reference harness: after the detect open, we also
// drive the SAME bytes through an explicit HFS-typed open (hfs_open directly,
// test=0) via tsk_fs_open_img with TSK_FS_TYPE_HFS_DETECT reselected as the
// concrete HFS type path, and we exercise hfs_dir_open_meta through
// tsk_fs_dir_open_meta on the detected fs's root. This opens a route into the
// hfs catalog traversal that the generic fls harness does not take (directory
// enumeration over the fuzzer-controlled catalog header), and the inum
// returned by hfs_find_highest_inum bounds the metadata walk below.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 512)
        return 0;

    // ---- Anchor: exact reference byte-to-API mapping ----
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // This call reproduces the PoC path: autodetect reaches hfs_open, which
    // calls hfs_find_highest_inum -> hfs_cat_traverse on the fuzzer-owned
    // catalog header.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // Drive the detected fs deeper through hfs_find_highest_inum's
        // consumers: metadata/dir walk over the same traversal state.
        TSK_INUM_T root = fs->root_inum;

        // Directory enumeration route (hfs_dir_open_meta via public API).
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Keep per-input work bounded.
            if (n > 256)
                n = 256;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // last_inum is derived from hfs_find_highest_inum; walking a couple of
        // metadata addresses near it re-enters the catalog traversal code.
        TSK_INUM_T hi = fs->last_inum;
        for (int k = 0; k < 2; ++k) {
            TSK_INUM_T a = (k == 0) ? root : hi;
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, a);
            if (mf != nullptr)
                tsk_fs_file_close(mf);
        }

        fs->close(fs);
    }

    // ---- Exploration: re-open the same bytes with the concrete HFS type ----
    // This forces the HFS opener path (test=0 semantics via the typed branch)
    // through tsk_fs_open_img_decrypt's ISHFS branch, a different call order
    // than the detect loop, still driving the fuzzer-owned catalog header into
    // hfs_find_highest_inum / hfs_cat_traverse.
    {
        TSK_IMG_INFO *img2 = mem_open(data, size);
        if (img2 != nullptr) {
            TSK_FS_INFO *fs2 =
                tsk_fs_open_img(img2, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs2 != nullptr) {
                // Exercise directory open on the explicitly-typed fs too.
                TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
                if (d2 != nullptr) {
                    size_t n = tsk_fs_dir_getsize(d2);
                    if (n > 64)
                        n = 64;
                    for (size_t i = 0; i < n; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(d2, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(d2);
                }
                fs2->close(fs2);
            }
            img2->close(img2);
        }
    }

    img->close(img);
    return 0;
}