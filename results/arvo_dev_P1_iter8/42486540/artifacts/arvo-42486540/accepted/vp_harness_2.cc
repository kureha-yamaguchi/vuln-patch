#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the fuzzed HFS+ image through the DIRECTORY ENUMERATION path
// (hfs_dir_open_meta -> hfs_cat_traverse) rather than the find_highest_inum
// path the recorded PoC takes. The same B-tree node/offset walk is exercised,
// but reached through tsk_fs_dir_open_meta with a fuzzer-owned CNID, so if the
// fix only hardened the find_highest callback this route still overflows.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // The PoC bytes ARE the HFS+ image; mem_open wants the raw buffer exactly
    // as the reference harness passes it (no re-encoding, no length prefix).
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = nullptr;
    try {
        // Force the HFS dialect so the fuzzer starts inside the right parser
        // instead of having to re-discover it; the catalog header fields
        // (nodesize/rootNode/totalNodes) and node records are owned by the
        // fuzzed bytes.
        fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    } catch (...) {
        img->close(img);
        return 0;
    }

    if (fs == nullptr) {
        // Fall back to generic auto-detect so other openers still get a chance
        // when the HFS magic is not present after mutation.
        try {
            fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        } catch (...) {
            img->close(img);
            return 0;
        }
    }

    if (fs == nullptr) {
        img->close(img);
        return 0;
    }

    // Carve a directory CNID from the FRONT of the fuzz buffer and give the
    // fuzzer the whole 32-bit range (do not clamp to a "safe" root inum): this
    // drives hfs_dir_open_meta -> hfs_cat_traverse down the index/leaf node
    // walk for an attacker-chosen catalog node.
    TSK_INUM_T cnid =
        (TSK_INUM_T)data[0] |
        ((TSK_INUM_T)data[1] << 8) |
        ((TSK_INUM_T)data[2] << 16) |
        ((TSK_INUM_T)data[3] << 24);

    // Route 1: directory enumeration by fuzzer-chosen CNID.
    try {
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, cnid);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Cap iteration so each input stays fast.
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }
    } catch (...) {
        try { fs->close(fs); } catch (...) {}
        img->close(img);
        return 0;
    }

    // Route 2: also enumerate the real root directory (another driver of the
    // same catalog B-tree traversal) to widen coverage of the node walk.
    try {
        TSK_FS_DIR *rdir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (rdir != nullptr) {
            size_t n = tsk_fs_dir_getsize(rdir);
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(rdir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(rdir);
        }
    } catch (...) {
        try { fs->close(fs); } catch (...) {}
        img->close(img);
        return 0;
    }

    try { fs->close(fs); } catch (...) {}
    img->close(img);
    return 0;
}