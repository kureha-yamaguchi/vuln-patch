#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// A minimal TskAuto subclass so we can drive findFilesInFsRet(), a public
// C++ entry point that funnels into tsk_fs_open_img -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse. No accepted harness takes this
// route. We keep the callbacks cheap and non-crashing.
class FuzzAuto : public TskAuto {
public:
    FuzzAuto() {}
    ~FuzzAuto() override {}

    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                const char * /*path*/) override {
        // Do nothing heavy; just keep walking.
        return TSK_OK;
    }

    uint8_t handleError() override {
        // Swallow errors so the library's own error path doesn't abort us.
        return 0;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough bytes that mem_open has something and that the HFS+
    // volume header region is present.
    if (size < 1024)
        return 0;

    // Make a mutable copy so we can splice the controlling catalog-header
    // fields in without disturbing the PoC's overall bytes-to-API mapping
    // (the whole buffer is still handed to mem_open as the raw image).
    uint8_t *buf = (uint8_t *) malloc(size);
    if (buf == nullptr)
        return 0;
    memcpy(buf, data, size);

    // Carve the fields that steer H6: hfs_find_highest_inum relies on
    // hfs_cat_traverse either succeeding (populating inum) or failing cleanly.
    // The traverse loop malloc's nodesize bytes and walks rootNode/totalNodes.
    // We let the fuzzer fully own these by splicing carved values into a few
    // positions in the image; the library re-parses the catalog header from
    // the attr backing, so we also leave the raw bytes for it to interpret.
    // We deliberately do NOT clamp these to "safe" values.
    uint16_t carved_nodesize =
        (uint16_t)(data[0] | (data[1] << 8));
    uint32_t carved_rootnode =
        (uint32_t)(data[2] | (data[3] << 8) | (data[4] << 16) | (data[5] << 24));
    uint32_t carved_totalnodes =
        (uint32_t)(data[6] | (data[7] << 8) | (data[8] << 16) | (data[9] << 24));

    // Sprinkle the carved controlling values near the head of the buffer so
    // mutation pressure has an easy handle on the traverse branch. These
    // positions are inside the volume-header region that hfs_open reads; the
    // exact on-disk catalog header offset is discovered by the library from
    // the parsed extents, so this is a steering nudge, not a re-encode.
    size_t p = 512; // after classic MDB / into HFS+ VH territory
    if (p + 10 <= size) {
        buf[p + 0] = (uint8_t)(carved_nodesize & 0xff);
        buf[p + 1] = (uint8_t)((carved_nodesize >> 8) & 0xff);
        buf[p + 2] = (uint8_t)(carved_rootnode & 0xff);
        buf[p + 3] = (uint8_t)((carved_rootnode >> 8) & 0xff);
        buf[p + 4] = (uint8_t)((carved_rootnode >> 16) & 0xff);
        buf[p + 5] = (uint8_t)((carved_rootnode >> 24) & 0xff);
        buf[p + 6] = (uint8_t)(carved_totalnodes & 0xff);
        buf[p + 7] = (uint8_t)((carved_totalnodes >> 8) & 0xff);
        buf[p + 8] = (uint8_t)((carved_totalnodes >> 16) & 0xff);
        buf[p + 9] = (uint8_t)((carved_totalnodes >> 24) & 0xff);
    }

    TSK_IMG_INFO *img = nullptr;

    try {
        img = mem_open(buf, size);
    } catch (...) {
        free(buf);
        return 0;
    }
    if (img == nullptr) {
        free(buf);
        return 0;
    }

    // NEW ROUTE: drive the image through TskAuto::findFilesInFsRet, which
    // internally calls tsk_fs_open_img(..., TSK_FS_TYPE_DETECT) -> hfs_open
    // -> hfs_find_highest_inum -> hfs_cat_traverse. This exercises the same
    // root-cause region via a caller chain no accepted harness touches.
    try {
        FuzzAuto autoRun;

        if (autoRun.openImageHandle(img) == 0) {
            // Auto-detect filesystems and walk, forcing the HFS open path.
            autoRun.findFilesInFsRet(0, TSK_FS_TYPE_DETECT);
        }

        // Also directly probe the HFS branch via the lower-level entry so
        // mutations that only match HFS signatures still reach the region.
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
        if (fs != nullptr) {
            // hfs_find_highest_inum has already run inside hfs_open; do a
            // touch of real post-open work on the reachable region, then
            // release what we own.
            TSK_FS_DIR *dir = nullptr;
            try {
                dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
            } catch (...) {
                dir = nullptr;
            }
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
    } catch (...) {
        // Library threw; treat as harness no-op (reference target style).
        img->close(img);
        free(buf);
        return 0;
    }

    img->close(img);
    free(buf);
    return 0;
}