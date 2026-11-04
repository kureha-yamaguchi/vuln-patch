#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: feed the raw (data,size) image to tsk_fs_open_img with
// TSK_FS_TYPE_DETECT exactly as the reference harness does. This keeps the
// recorded HFS+ PoC's byte-to-API mapping intact, so the PoC still walks the
// catalog B-tree through hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// and reproduces the known heap-buffer-overflow.
//
// Explore: after the auto-detect open (which already tries NTFS/FAT/EXT/UFS/
// YAFFS2/HFS/ISO9660/APFS in turn on the same bytes), we additionally drive
// the same image bytes through the auto-detect open at a SECOND offset. The
// fuzzer's mutations of the PoC can flip the volume magic so a different
// opener consumes the bytes and walks its own on-disk structures, exercising
// the same "trust the header size/count field" assumption in a sibling
// dialect. We also re-enter the HFS+ opener directly so the catalog-walk path
// is reached along a non-auto-detect route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // --- Anchor: same mapping as the reference harness ---
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Drive a little deeper like the reference target does, so on the fixed
    // build the sibling dialects get real work.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  }

  // --- Explore 1: auto-detect open at a fuzzer-controlled secondary offset. ---
  // This lets mutated bytes select a different opener (NTFS/ISO9660/FAT/...)
  // consuming the same image from a different starting point, reaching sibling
  // "header field is trustworthy" assumptions in those parsers.
  if (size >= 4) {
    TSK_OFF_T off =
        (TSK_OFF_T)((uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24));
    // Keep within the image so mem_open-backed reads stay meaningful.
    if (img->size > 0)
      off %= img->size;
    else
      off = 0;

    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, off, TSK_FS_TYPE_DETECT);
    if (fs2 != nullptr) {
      fs2->close(fs2);
    }
  }

  // --- Explore 2: force the HFS+ opener directly (non-auto-detect route into
  // hfs_open / hfs_find_highest_inum / hfs_cat_traverse). ---
  TSK_FS_INFO *fs3 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs3 != nullptr) {
    fs3->close(fs3);
  }

  img->close(img);
  return 0;
}