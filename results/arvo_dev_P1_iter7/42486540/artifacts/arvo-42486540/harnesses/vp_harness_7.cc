#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route: reach hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse via
// the TskAuto public entry point (TskAuto::findFilesInFsRet -> tsk_fs_open_img),
// a path no accepted harness drives. We keep the reference harness's exact
// byte-to-API mapping (data,size) -> mem_open, so the recorded PoC still lands
// in the vulnerable catalog traversal.

// Minimal TskAuto subclass so we can instantiate and drive findFilesInFsRet.
class HfsAuto : public TskAuto {
public:
    virtual uint8_t handleError() { return 0; }
    virtual TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                        const char * /*path*/) {
        return TSK_OK;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Same byte-to-API mapping as the reference harness: feed the raw bytes
    // to the in-memory image. Auto-detect will route HFS+ signature images
    // through hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // NEW ROUTE: open the filesystem through the TskAuto public API, which
    // internally calls tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT). This
    // reaches the same catalog traversal via a call chain no accepted harness
    // exercises (TskAuto::findFilesInFsRet).
    {
        HfsAuto automator;
        if (automator.openImageHandle(img) == 0) {
            // Drives tsk_fs_open_img under the hood, which dispatches into
            // hfs_open for HFS+ signature images, running the vulnerable
            // hfs_find_highest_inum / hfs_cat_traverse path.
            automator.findFilesInFsRet(0, TSK_FS_TYPE_DETECT);
            automator.closeImage();
            // closeImage() releases the image handle owned by TskAuto; do not
            // double-close below.
            return 0;
        }
    }

    // If the TskAuto path could not take ownership of the image, fall back to
    // the direct public entry point so the PoC still reaches the anchor.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        fs->close(fs);
    }
    img->close(img);
    return 0;
}