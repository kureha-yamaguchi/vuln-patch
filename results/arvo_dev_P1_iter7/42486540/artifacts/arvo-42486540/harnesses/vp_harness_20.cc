#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6 variant, but opened through a NEW public entry point into the HFS catalog
// traversal region: TskAuto::findFilesInFsRet(offset, TSK_FS_TYPE_HFS_DETECT).
// That path forwards to tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
// -> hfs_find_highest_inum -> hfs_cat_traverse, and then recurses into
// directory/file walking, exercising the catalog node offsets along a route
// no accepted harness has driven.
//
// A minimal TskAuto subclass is required because TskAuto is abstract
// (processFile is pure virtual). We implement it as a near no-op so the
// per-input work stays small.

class FuzzAuto : public TskAuto {
public:
    FuzzAuto() {}
    virtual ~FuzzAuto() {}

    // Required pure-virtual override. Keep it trivial.
    virtual TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
        const char * /*path*/) override {
        return TSK_OK;
    }

    // Avoid any heavy per-content reads; just acknowledge content.
    virtual TSK_RETVAL_ENUM processAttribute(TSK_FS_FILE * /*fs_file*/,
        const TSK_FS_ATTR * /*fs_attr*/, const char * /*path*/) override {
        return TSK_OK;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a fuzzer-controlled byte offset from the first bytes. Give
    // libFuzzer the whole 32-bit range (masked to keep it plausible but not
    // clamped to a single "safe" value) so the HFS-wrapper embedded-offset
    // and catalog node math can be reached at varying positions.
    uint32_t off_raw =
        ((uint32_t)data[0]) |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);
    // Keep the offset within the image size so the superblock read has a
    // chance to land on the fuzzed bytes rather than always failing EOF.
    TSK_OFF_T offset = 0;
    if (size > 0)
        offset = (TSK_OFF_T)(off_raw % (uint32_t)size);

    // Build the in-memory image directly from the fuzz bytes, exactly as the
    // reference harness does (no re-encoding, no length prefix). The recorded
    // PoC is a valid seed for this construction.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // NEW ROUTE: drive the image through TskAuto, a public auto-analysis entry
    // point, instead of calling tsk_fs_open_img directly. openImage attaches
    // the already-constructed image handle; findFilesInFsRet then opens the
    // file system (HFS detect) at the fuzzer-chosen offset and walks it.
    {
        FuzzAuto autoFs;

        // openImageHandle takes ownership semantics via TskAuto; we keep the
        // img pointer to close it ourselves afterwards only if TskAuto did not.
        if (autoFs.openImageHandle(img) == 0) {

            // Anchor + explore: first drive the parsed state through the
            // auto-analysis file-system opener/walker (new route), then this
            // call ultimately reaches hfs_cat_traverse for the catalog scan.
            autoFs.findFilesInFsRet((TSK_OFF_T)offset, TSK_FS_TYPE_HFS_DETECT);

            // Also exercise offset 0 (the PoC's own offset) as a second pass
            // so mutation that reshapes the superblock still reaches the
            // catalog traversal even when the carved offset misses.
            if (offset != 0) {
                autoFs.findFilesInFsRet((TSK_OFF_T)0, TSK_FS_TYPE_HFS_DETECT);
            }

            // TskAuto owns the image once openImageHandle succeeded; let its
            // destructor / closeImage handle teardown. Do not close img here.
            autoFs.closeImage();
            return 0;
        }
    }

    // If TskAuto could not take the handle, close it ourselves.
    img->close(img);
    return 0;
}