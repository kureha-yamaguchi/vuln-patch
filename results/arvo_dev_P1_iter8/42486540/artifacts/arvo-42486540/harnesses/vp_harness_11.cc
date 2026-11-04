#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect loop.
//
// Root cause under study: openers trust size/count fields parsed from the
// on-disk structures (HFS catalog nodesize/totalNodes/num_rec drive an
// unchecked offset walk in hfs_cat_traverse). The same "header field is a
// trustworthy size/count" assumption is made independently by every other
// opener (NTFS, FAT, EXT, ISO9660, UFS, YAFFS2, APFS) that
// tsk_fs_open_img_decrypt calls on the same raw image buffer.
//
// This harness drives the SAME raw PoC bytes through the full auto-detect
// path (TSK_FS_TYPE_DETECT) so the fuzzer's mutation of the leading
// magic/boot-sector bytes can flip which opener consumes the image, walking
// a different dialect's structures. It also exercises an explicitly-typed
// second pass so a sibling opener is reached even when auto-detect bails
// because two filesystems match.
//
// Route novelty vs the anchored HFS harness: we call tsk_fs_open_img with
// explicit non-DETECT FS types (ntfs/fat/ext/iso9660), driving ntfs_open /
// fatfs_open / ext2fs_open / iso9660_open on the fuzzed bytes before (and
// independent of) any HFS path. That opens the sibling-opener route named in
// H7 and in the "callees of tsk_fs_open_img_decrypt" list.

static void drive_type(const uint8_t *data, size_t size, TSK_FS_TYPE_ENUM t) {
    TSK_IMG_INFO *img = nullptr;
    try {
        img = mem_open(data, size);
    } catch (...) {
        return;
    }
    if (img == nullptr)
        return;

    TSK_FS_INFO *fs = nullptr;
    try {
        fs = tsk_fs_open_img(img, 0, t);
    } catch (...) {
        img->close(img);
        return;
    }

    if (fs != nullptr) {
        // Touch the opened filesystem a little so partially-built, header-
        // trusting structures get walked (same style as the reference target,
        // but shallow to stay fast).
        try {
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
            if (dir != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir);
                if (n > 64) n = 64;
                for (size_t i = 0; i < n; ++i) {
                    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                    if (f != nullptr)
                        tsk_fs_file_close(f);
                }
                tsk_fs_dir_close(dir);
            }
        } catch (...) {
            // fall through to close
        }
        try {
            fs->close(fs);
        } catch (...) {
        }
    }

    try {
        img->close(img);
    } catch (...) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve one selector byte from the fuzz input that chooses which opener
    // path we exercise this iteration. The remaining bytes are passed to the
    // image UNCHANGED (no re-encoding, no length prefix) so the recorded PoC
    // remains a valid seed: selector 0 => full auto-detect on the raw bytes,
    // which is exactly what the reference harness does with FSTYPE=DETECT.
    //
    // We deliberately do NOT clamp the dialect fields the openers read; the
    // library parses them from the raw image and the fuzzer owns every byte.
    uint8_t selector = data[0] & 0x07;

    // The image is the full (data,size) buffer, same bytes-to-API mapping as
    // the reference harness. mem_open copies / references the whole buffer and
    // detection reads magic/header bytes straight out of it.
    const uint8_t *img_data = data;
    size_t img_size = size;

    switch (selector) {
        case 0:
            // Anchor: full auto-detect loop, identical to the PoC's own path.
            drive_type(img_data, img_size, TSK_FS_TYPE_DETECT);
            break;
        case 1:
            // Force NTFS opener directly on the fuzzed bytes.
            drive_type(img_data, img_size, TSK_FS_TYPE_NTFS_DETECT);
            break;
        case 2:
            // Force FAT opener directly.
            drive_type(img_data, img_size, TSK_FS_TYPE_FAT_DETECT);
            break;
        case 3:
            // Force EXT2/3/4 opener directly.
            drive_type(img_data, img_size, TSK_FS_TYPE_EXT_DETECT);
            break;
        case 4:
            // Force ISO9660 opener directly.
            drive_type(img_data, img_size, TSK_FS_TYPE_ISO9660_DETECT);
            break;
        case 5:
            // Force UFS/FFS opener directly.
            drive_type(img_data, img_size, TSK_FS_TYPE_FFS_DETECT);
            break;
        case 6:
            // Force YAFFS2 opener directly.
            drive_type(img_data, img_size, TSK_FS_TYPE_YAFFS2_DETECT);
            break;
        case 7:
        default:
            // Force HFS opener directly (keeps the original anchored site
            // reachable through an explicit non-DETECT type).
            drive_type(img_data, img_size, TSK_FS_TYPE_HFS_DETECT);
            break;
    }

    return 0;
}