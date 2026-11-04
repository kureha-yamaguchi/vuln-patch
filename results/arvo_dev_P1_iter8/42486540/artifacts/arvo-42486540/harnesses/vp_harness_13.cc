#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect loop. The reference harness feeds
// (data,size) straight into tsk_fs_open_img(img, 0, FSTYPE). Here we keep that
// exact byte-to-API mapping but:
//   (1) first drive the SAME raw bytes through the auto-detect route
//       (TSK_FS_TYPE_DETECT), which fans out to every opener in
//       tsk_fs_open_img_decrypt's FS_OPENERS table (ntfs_open, fatfs_open,
//       ext2fs_open, ffs_open, yaffs2_open, hfs_open, iso9660_open,
//       apfs_open_auto_detect). The fuzzer's mutations of the PoC can flip the
//       volume magic so a different (sibling) opener consumes the bytes and
//       walks its own on-disk structures with the same "trust the header
//       size/count" assumption.
//   (2) then anchor the known HFS+ route by opening explicitly as HFS, which
//       reproduces the recorded crash's call chain
//       (hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse).
//
// All field carving is implicit: the whole (data,size) IS the image, and the
// fuzzer owns the leading magic/boot bytes that select which opener runs. We do
// not clamp any controlling field.
//
// We open each image handle fresh so one opener's consumption of the buffer
// never disturbs the next.

static void try_open_type(const uint8_t *data, size_t size,
                          TSK_FS_TYPE_ENUM ftype) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return;

  TSK_FS_INFO *fs = nullptr;
  try {
    fs = tsk_fs_open_img(img, 0, ftype);
  } catch (...) {
    img->close(img);
    return;
  }

  if (fs != nullptr) {
    try {
      // Light traversal to exercise the opened filesystem's metadata path.
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    } catch (...) {
    }
    fs->close(fs);
  }

  img->close(img);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // (1) NEW ROUTE: auto-detect fans out through tsk_fs_open_img_decrypt to all
  //     sibling openers on the identical raw bytes. This is the path no accepted
  //     harness drives (the reference harness only ever used a fixed FSTYPE).
  try_open_type(data, size, TSK_FS_TYPE_DETECT);

  // (2) EXPLICIT sibling dialects: give the fuzzer a direct line into each
  //     opener's own header parsing, so a mutated PoC that no longer looks like
  //     HFS+ still reaches a parser rather than being rejected by detection.
  try_open_type(data, size, TSK_FS_TYPE_NTFS_DETECT);
  try_open_type(data, size, TSK_FS_TYPE_FAT_DETECT);
  try_open_type(data, size, TSK_FS_TYPE_EXT_DETECT);
  try_open_type(data, size, TSK_FS_TYPE_ISO9660_DETECT);

  // (3) ANCHOR: reproduce the recorded crash's own call chain explicitly as
  //     HFS+ so the seeded PoC still drives hfs_open ->
  //     hfs_find_highest_inum -> hfs_cat_traverse with the reference harness's
  //     exact byte-to-API mapping.
  try_open_type(data, size, TSK_FS_TYPE_HFS_DETECT);

  return 0;
}