#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: feed the raw (data, size) bytes to tsk_fs_open_img with
// TSK_FS_TYPE_DETECT exactly as the reference harness does, so the recorded
// HFS+ PoC drives hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// Explore: TSK_FS_TYPE_DETECT iterates EVERY opener (ntfs_open, fatfs_open,
// ext2fs_open, ffs_open, yaffs2_open, hfs_open, iso9660_open, apfs) on the
// same image buffer. The fuzzer's mutations of the PoC can flip the volume
// magic / boot-sector bytes so a DIFFERENT opener consumes the bytes and
// walks its own on-disk structures with the same 'trust-the-header-size'
// assumption. We reach this through the generic detect path (the reference
// harness is built per-FSTYPE, so this DETECT route and its sibling openers
// are a new path into the region).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary route: auto-detect. This calls tsk_fs_open_img_decrypt which
  // walks the full FS_OPENERS table (NTFS/FAT/EXT/UFS/YAFFS2/HFS/ISO9660/APFS)
  // against the same raw bytes. The recorded HFS+ PoC still reaches hfs_open
  // (and thus hfs_cat_traverse) through this path; mutated inputs that flip
  // the magic exercise the sibling openers instead.
  TSK_FS_INFO *fs = nullptr;
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    img->close(img);
    return 0;
  }

  if (fs != nullptr) {
    // Drive a little real work through whichever FS detected, so the fixed
    // build keeps exploring past open.
    try {
      TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
      if (file != nullptr)
        tsk_fs_file_close(file);
    } catch (...) {
      // fall through to cleanup
    }
    try {
      fs->close(fs);
    } catch (...) {
    }
  }

  img->close(img);
  return 0;
}