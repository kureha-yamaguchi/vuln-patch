#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw image bytes through tsk_fs_open_img with
// TSK_FS_TYPE_DETECT so that tsk_fs_open_img_decrypt's auto-detect loop
// consumes them. The PoC bytes still reach hfs_open exactly as the
// reference harness feeds them (mem_open(data,size) -> tsk_fs_open_img at
// offset 0). Around that anchor we exercise additional open modes and a
// second entry point (tsk_fs_dir_open_meta on the detected fs) so that on
// the fixed build the harness keeps running and the fuzzer explores the
// sibling filesystem openers (NTFS/FAT/EXT/ISO9660/...) when a mutation
// flips the volume magic.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- Anchor: identical byte-to-API mapping as the reference harness ---
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary auto-detect path -> tsk_fs_open_img_decrypt -> hfs_open/others.
  // This is the recorded crash route and also the route by which a mutated
  // magic selects a different opener (ntfs/fat/ext/iso9660/...).
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Explore: walk directory metadata through the detected filesystem,
    // which (for HFS+) routes into hfs_dir_open_meta -> hfs_cat_traverse
    // via the leaf-node callback (H3) instead of the find_highest path.
    TSK_INUM_T addr = fs->root_inum;

    // Let the fuzz bytes steer the inode we try to open so other
    // record-offset walks in the catalog B-tree get exercised.
    if (size >= 8) {
      TSK_INUM_T carved = 0;
      for (int i = 0; i < 8; ++i)
        carved = (carved << 8) | (TSK_INUM_T)data[i];
      // Keep root walk too, but also try a carved inode below.
      TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, carved);
      if (d2 != nullptr) {
        size_t n = tsk_fs_dir_getsize(d2);
        for (size_t i = 0; i < n && i < 64; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(d2, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(d2);
      }
    }

    TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, addr);
    if (d != nullptr) {
      size_t n = tsk_fs_dir_getsize(d);
      for (size_t i = 0; i < n && i < 256; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(d);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}