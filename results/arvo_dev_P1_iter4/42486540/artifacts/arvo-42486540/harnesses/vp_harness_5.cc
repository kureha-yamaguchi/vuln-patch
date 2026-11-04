#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 route: HFS-wrapped HFS+ recursion path.
//
// Anchor: feed the raw PoC bytes to tsk_fs_open_img(..., TSK_FS_TYPE_DETECT)
// exactly as the reference harness does, so the recorded PoC still drives the
// known catalog-traversal overrun straight through the autodetect dispatcher.
//
// Explore: when the raw open yields a live fs, walk it through directory
// enumeration APIs (hfs_dir_open_meta via tsk_fs_dir_open_meta, and catalog
// lookups via tsk_fs_path2inum) that the reference fls path does not exercise
// the same way. Then, independently, build a synthetic HFS *wrapper* that
// points its embedded-FS extent back into the caller-supplied bytes, forcing
// hfs_open to recurse into an inner HFS+ volume whose catalog header/node come
// straight from the fuzz input — driving hfs_find_highest_inum/hfs_cat_traverse
// along the recursive branch rather than the top-level one.

static void explore_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Route 1: directory enumeration (hfs_dir_open_meta -> hfs_cat_traverse).
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 256) n = 256;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr) {
                tsk_fs_file_close(f);
            }
        }
        tsk_fs_dir_close(dir);
    }

    // Route 2: catalog path lookup (hfs_cat_get_record_offset -> hfs_cat_traverse).
    TSK_INUM_T result = 0;
    tsk_fs_path2inum(fs, "/", &result, nullptr);
}

// Build a synthetic HFS wrapper MDB in front of the fuzz bytes so hfs_open
// takes the "HFS-wrapped HFS+" recursion branch. We splice caller-controlled
// bytes into the wrapper fields that drive hfsplus_offset, and leave the
// remainder of the buffer as raw fuzz payload for the inner volume.
//
// The MDB superblock lives at HFS_VH_OFF (byte 1024) in the image. We craft a
// buffer whose byte 1024 onward is an hfs_mdb with:
//   signature            = HFS_VH_SIG_HFS       ("BD")
//   drEmbedSigWord       = HFS_VH_SIG_HFSPLUS   ("H+")
//   drAlBlSt / drAlBlkSiz / drEmbedExtent_startBlock : carved from fuzz bytes
// so hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock, pointing the inner
// HFS+ superblock read at an attacker-chosen offset inside the same image.

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: raw PoC path, identical byte-to-API mapping as reference. ---
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Reference-equivalent walk plus extra enumeration routes.
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                explore_fs(fs);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- EXPLORE: synthetic HFS wrapper forcing hfs_open recursion. ---
    // Need enough bytes to host an MDB at offset 1024 and some inner payload.
    const size_t kMdbOff = 1024;          // HFS_VH_OFF
    const size_t kMinWrap = kMdbOff + 512 + 2048;
    if (size >= 16) {
        // Carve the controlling wrapper fields from the first fuzz bytes so the
        // fuzzer owns the recursion offset directly.
        uint16_t drAlBlSt = (uint16_t)((data[0] << 8) | data[1]);
        uint32_t drAlBlkSiz =
            (uint32_t)((data[2] << 24) | (data[3] << 16) |
                       (data[4] << 8) | data[5]);
        uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

        size_t total = size < kMinWrap ? kMinWrap : size;
        uint8_t *buf = (uint8_t *)calloc(1, total);
        if (buf != nullptr) {
            // Copy the full fuzz payload so the inner volume body is
            // attacker-controlled, including any region hfsplus_offset lands in.
            memcpy(buf, data, size);

            // Overlay the wrapper MDB at the fixed superblock offset.
            uint8_t *mdb = buf + kMdbOff;
            // hfs_mdb layout (big-endian HFS classic):
            //   offset 0  : drSigWord (signature)            [2]
            //   ...
            // We write the fields hfs_open reads by their documented offsets.
            // signature
            put_be16(mdb + 0x00, HFS_VH_SIG_HFS);
            // drAlBlSt is at offset 0x1C in the classic MDB.
            put_be16(mdb + 0x1C, drAlBlSt);
            // drAlBlkSiz is at offset 0x14.
            put_be32(mdb + 0x14, drAlBlkSiz);
            // drEmbedSigWord at offset 0x7C.
            put_be16(mdb + 0x7C, HFS_VH_SIG_HFSPLUS);
            // drEmbedExtent startBlock at offset 0x7E.
            put_be16(mdb + 0x7E, startBlock);

            TSK_IMG_INFO *img2 = mem_open(buf, total);
            if (img2 != nullptr) {
                TSK_FS_INFO *fs2 =
                    tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
                if (fs2 != nullptr) {
                    tsk_fs_fls(fs2, TSK_FS_FLS_FULL, fs2->root_inum,
                               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                    explore_fs(fs2);
                    fs2->close(fs2);
                }
                img2->close(img2);
            }
            free(buf);
        }
    }

    return 0;
}