#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: hfs_find_highest_inum — reached through hfs_open during
// tsk_fs_open_img(...) in autodetect mode, exactly the PoC path.
//
// Anchor: feed (data,size) straight to tsk_fs_open_img with
// TSK_FS_TYPE_DETECT, identical byte-to-API mapping as the reference
// harness. This drives hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse on the fuzzer-owned catalog B-tree header.
//
// Explore: after (or alongside) the autodetect open, also drive the
// SAME bytes explicitly into hfs_open via the HFS-typed branch of
// tsk_fs_open_img (TSK_FS_TYPE_HFS_DETECT with test=0 path), a call
// the reference harness never makes, so on the fixed build the fuzzer
// gets a second, directly-HFS-typed route into hfs_find_highest_inum's
// catalog walk without relying on autodetect uniqueness semantics.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // --- Anchor path: exact reference byte-to-API mapping ---------------
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Drive the highest-inum / catalog-walk machinery a little
                // further via the public API before releasing.
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- Exploration: explicitly HFS-typed open, a route the reference
    //     harness does not take. Same bytes, no re-encoding. This forces
    //     the hfs_open path (hence hfs_find_highest_inum) even when
    //     autodetect would otherwise discard it. --------------------------
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    return 0;
}