#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive (data,size) into hfs_find_highest_inum via the exact PoC
// byte-to-API mapping (mem_open + tsk_fs_open_img with autodetect), then
// EXPLORE a new route into the same region through a different public
// entry point: TskAuto::findFilesInFsRet(), which reaches
// tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open -> ... ->
// hfs_find_highest_inum along a call path no accepted harness drives.

namespace {

// Minimal TskAuto subclass so we can call the protected/public entry
// findFilesInFsRet(), which internally opens a filesystem on the image
// and walks it -- a distinct route into the crash region.
class ExploreAuto : public TskAuto {
public:
    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                const char * /*a_path*/) override {
        return TSK_OK;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---- ANCHOR: exact reference byte-to-API mapping ----
    // Pass the whole (data,size) buffer unmodified through the in-memory
    // image to tsk_fs_open_img with autodetect, exactly as the reference
    // harness does. This is the path the recorded PoC was shaped for and
    // crashes immediately on the vulnerable build.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Drive the opened filesystem a little further; this
                // re-enters the catalog B-tree traversal via directory
                // enumeration (hfs_dir_open_meta -> hfs_cat_traverse).
                TSK_FS_DIR *dir =
                    tsk_fs_dir_open_meta(fs, fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    for (size_t i = 0; i < n && i < 64; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(dir);
                }
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORE: new route into the same region ----
    // TskAuto::findFilesInFsRet() is a public entry point that no accepted
    // harness calls. It opens the same image via tsk_fs_open_img_decrypt
    // (same opener table, same hfs_open -> hfs_find_highest_inum chain) but
    // along the TskAuto auto-processing path. Feed it the identical bytes so
    // the fuzzer can explore this alternate route on the fixed build.
    {
        TSK_IMG_INFO *img2 = mem_open(data, size);
        if (img2 != nullptr) {
            ExploreAuto auto_obj;
            if (auto_obj.openImageHandle(img2) == 0) {
                // Autodetect filesystem starting at offset 0, walking the
                // filesystem via the TskAuto machinery.
                auto_obj.findFilesInFsRet((TSK_OFF_T)0, TSK_FS_TYPE_DETECT);

                // Also exercise the explicit HFS opener path through the
                // same auto object, in case autodetect de-prioritises it.
                auto_obj.findFilesInFsRet((TSK_OFF_T)0, TSK_FS_TYPE_HFS_DETECT);
            }
            // TskAuto owns img2 via openImageHandle; close through it.
            auto_obj.closeImage();
        }
    }

    return 0;
}