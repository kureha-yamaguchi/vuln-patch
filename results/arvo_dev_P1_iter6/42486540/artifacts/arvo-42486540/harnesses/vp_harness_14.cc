#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the region: TskAuto::findFilesInFsRet() reaches
// tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse through a public C++ entry
// point that none of the accepted harnesses use. We subclass TskAuto so
// we can drive the same raw image bytes down that alternate path, while
// still feeding (data,size) to the API exactly as the reference harness
// does (whole buffer, offset 0, no prefix consumed).

namespace {

class HarnessAuto : public TskAuto {
public:
    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                const char * /*a_path*/) override {
        return TSK_OK;
    }
    uint8_t handleError() override {
        return 0;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Build the in-memory image exactly like the reference harness.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- New route: drive the same bytes through TskAuto -------------
    // findFilesInFsRet(0, TSK_FS_TYPE_DETECT) internally calls
    // tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) -> hfs_open ->
    // hfs_find_highest_inum -> hfs_cat_traverse, i.e. the same crash
    // region reached via a public entry point no accepted harness uses.
    {
        HarnessAuto autoObj;
        if (autoObj.openImageHandle(img) == 0) {
            // Same bytes, same offset, autodetect -> hfs_open path.
            autoObj.findFilesInFsRet((TSK_OFF_T) 0, TSK_FS_TYPE_DETECT);
        }
        // Do not close img here: TskAuto does not own it (openImageHandle
        // takes an existing handle); we close it once below.
    }

    // ---- Anchor: reproduce the reference harness byte->API mapping ----
    // This is the exact call that the recorded PoC was shaped for; the
    // whole buffer is the catalog/superblock image, offset 0, autodetect.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        fs->close(fs);
    }

    img->close(img);
    return 0;
}