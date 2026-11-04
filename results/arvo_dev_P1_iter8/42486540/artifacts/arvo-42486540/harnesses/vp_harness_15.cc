#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 variant: drive the exact PoC bytes through the auto-detect open path
// (tsk_fs_open_img with TSK_FS_TYPE_DETECT), which internally runs EVERY
// filesystem opener (ntfs/fat/ext/ffs/yaffs2/hfs/iso9660/apfs) on the same
// raw image buffer. The recorded PoC reaches hfs_cat_traverse through the
// HFS opener in this loop; mutations that flip the volume magic let a
// DIFFERENT opener consume the same bytes and walk its own trust-the-header
// structures. We keep the reference harness's byte-to-API mapping exactly:
// the entire (data, size) is the image, offset 0, autodetect type.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ANCHOR: same mapping as the reference harness. The PoC first byte is
    // 0x8a and the HFS signature check in hfs_open consumes the superblock
    // from HFS_VH_OFF; autodetect reaches hfs_open as one of the openers.
    // This is the route the PoC was shaped for; mutations steer it into
    // sibling openers (NTFS/ISO9660/FAT/EXT/...) reached from the SAME call.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // EXPLORE: drive the detected filesystem through metadata/directory
        // enumeration — this exercises hfs_dir_open_meta / tsk_fs_dir_open_meta
        // (another caller chain into hfs_cat_traverse) as well as the sibling
        // openers' own structures when autodetect picked them.
        TSK_INUM_T root = fs->root_inum;

        TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, root);
        if (file != nullptr) {
            tsk_fs_file_close(file);
        }

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Cap iteration to keep per-input work small.
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr) {
                    tsk_fs_file_close(f);
                }
            }
            tsk_fs_dir_close(dir);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}