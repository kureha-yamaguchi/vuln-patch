#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 route: reach hfs_find_highest_inum -> hfs_cat_traverse, but through a
// DIFFERENT public entry point than the reference harness (which goes via
// tsk_fs_open_img + tsk_fs_fls). This harness drives the same bytes through
// TskAuto::findFilesInFsRet(), a new route into tsk_fs_open_img that no
// accepted harness calls, and (after the open) also exercises the auto
// framework's directory walk so the fixed build explores further.
//
// The bytes-to-API mapping is preserved: (data, size) -> mem_open image,
// opened at offset 0 with HFS auto-detect, exactly as the PoC expects.

namespace {

// Minimal TskAuto subclass so we can call the protected findFilesInFsRet
// entry point and let the framework drive filesystem open + walk.
class HfsAuto : public TskAuto {
public:
    HfsAuto() {}
    virtual ~HfsAuto() {}

    // Required pure-virtual override: called per file during the walk.
    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
        const char * /*path*/) override {
        return TSK_OK;
    }

    // Public shim to reach the protected entry point.
    TSK_RETVAL_ENUM runFsOpen(TSK_OFF_T start) {
        return findFilesInFsRet(start, TSK_FS_TYPE_DETECT);
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32)
        return 0;

    // Build the in-memory image exactly as the reference harness does, so the
    // recorded PoC remains a valid seed and the HFS+ signature in the bytes
    // still drives auto-detect into hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Route A (new): drive the same bytes through the TskAuto framework, which
    // internally calls tsk_fs_open_img(img, start, TSK_FS_TYPE_DETECT) and,
    // on success, walks the filesystem. This enters the vulnerable region via
    // findFilesInFsRet -> tsk_fs_open_img, a path the accepted harnesses do
    // not take.
    {
        HfsAuto auto_obj;
        if (auto_obj.openImageHandle(img) == 0) {
            // findFilesInFsRet opens the FS (reaching hfs_find_highest_inum /
            // hfs_cat_traverse) and, if open succeeds, walks it.
            auto_obj.runFsOpen(0);
        }
        // auto_obj destructor does not own `img` (we opened the handle
        // ourselves via openImageHandle, but closeImage only closes what the
        // framework owns). We close img explicitly below.
    }

    img->close(img);
    return 0;
}