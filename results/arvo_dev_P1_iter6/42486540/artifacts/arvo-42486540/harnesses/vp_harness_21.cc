#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// A minimal TskAuto subclass so we can drive the alternate public entry
// point TskAuto::findFilesInFsRet into the same HFS open / cat_traverse region
// via a different route than the reference harness.
class HfsAuto : public TskAuto {
public:
    virtual TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                        const char * /*a_path*/) {
        return TSK_OK;
    }
    virtual TSK_FILTER_ENUM filterFs(TSK_FS_INFO * /*fs_info*/) {
        return TSK_FILTER_CONT;
    }
    virtual uint8_t handleError() {
        return 0;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) Build the in-memory image EXACTLY like the reference harness:
    //    pass (data, size) straight through, no prefix, no re-encoding.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // 2) ANCHOR: reproduce the reference harness's byte-to-API mapping.
    //    This is the PoC's own path:
    //    tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
    //    -> hfs_find_highest_inum -> hfs_cat_traverse.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive a bit deeper than just opening, exercising the catalog walk
        // through directory enumeration as well.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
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

    // 3) EXPLORE A NEW ROUTE into the same region through a public entry point
    //    that no accepted harness calls: TskAuto::findFilesInFsRet, which
    //    itself calls tsk_fs_open_img -> ... -> hfs_open -> hfs_cat_traverse.
    //    Reuse the same img (library does not own it) and the same bytes.
    {
        HfsAuto automata;
        if (automata.openImageHandle(img) == 0) {
            // Drive the auto machinery into the filesystem open / walk at
            // offset 0 with autodetect, reaching the HFS catalog region via
            // a different call chain than the anchor above.
            automata.findFilesInFs((TSK_OFF_T) 0, TSK_FS_TYPE_DETECT);
        }
    }

    img->close(img);
    return 0;
}