#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Minimal TskAuto subclass so we can drive the HFS open path through the
// TskAuto::findFilesInFsRet route (which internally forwards to
// tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse). This is a different public
// entry point into the vulnerable region than the direct tsk_fs_open_img
// call the reference harness makes, so it opens a new route while keeping
// the exact same byte-to-API mapping (the whole image comes from mem_open).
class HfsAuto : public TskAuto {
public:
    TSK_FILTER_ENUM filterFs(TSK_FS_INFO * /*fs_info*/) override {
        // Stop after the filesystem has been opened; the vulnerable
        // traversal (hfs_find_highest_inum / hfs_cat_traverse) already
        // ran inside tsk_fs_open_img before this callback is reached.
        return TSK_FILTER_STOP;
    }

    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                const char * /*a_path*/) override {
        return TSK_OK;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Build the in-memory image exactly like the reference harness: the
    // whole (data, size) buffer *is* the raw image, no prefix consumed,
    // no re-encoding. This keeps the recorded PoC a valid seed.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- NEW ROUTE: drive the image through TskAuto::findFilesInFsRet ----
    // This forwards to tsk_fs_open_img(img, start, TSK_FS_TYPE_DETECT),
    // which auto-detects and selects hfs_open for an HFS+ signature,
    // reaching hfs_find_highest_inum -> hfs_cat_traverse on the catalog
    // B-tree parsed from the fuzz bytes (the H4 call site).
    {
        HfsAuto automator;
        if (automator.openImageHandle(img) == 0) {
            // findFilesInFsRet opens the FS at the given offset via the
            // public tsk_fs_open_img path and performs the catalog
            // traversal; a TSK_FS_DIR may or may not be returned.
            TSK_FS_DIR *dir = nullptr;
            automator.findFilesInFsRet(0, TSK_FS_TYPE_DETECT, &dir);
            // automator owns the image via openImageHandle bookkeeping,
            // but it does not take ownership of our mem_open'd img for
            // closing; we close img ourselves below after closeImage.
            automator.closeImage();
        }
    }

    // ---- ANCHOR: also exercise the direct auto-detect open path so the
    // PoC reliably reproduces the catalog traversal if the TskAuto wrapper
    // short-circuits. Re-open a fresh image for this (the previous one was
    // consumed/closed by closeImage). ----
    TSK_IMG_INFO *img2 = mem_open(data, size);
    if (img2 == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive the parsed HFS+ state deeper through a sibling call path:
        // open the root directory metadata, which walks catalog leaf nodes
        // via hfs_dir_open_meta -> hfs_cat_traverse, a different caller of
        // the vulnerable traversal than hfs_find_highest_inum.
        TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (d != nullptr) {
            size_t n = tsk_fs_dir_getsize(d);
            // Bound iteration so per-input work stays small.
            if (n > 64) n = 64;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(d);
        }
        fs->close(fs);
    }

    img2->close(img2);
    return 0;
}