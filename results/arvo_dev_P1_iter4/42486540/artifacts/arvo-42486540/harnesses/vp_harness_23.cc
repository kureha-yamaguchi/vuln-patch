#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6: tsk_fs_open_img_decrypt (autodetect loop).
//
// Keep the reference harness's byte-to-API mapping EXACTLY: the raw fuzz
// bytes are passed to mem_open() unmodified and fed to tsk_fs_open_img()
// with TSK_FS_TYPE_DETECT, so the HFS opener runs during autodetection
// and reaches hfs_cat_traverse exactly as the recorded PoC expects.
//
// The exploration: instead of calling tsk_fs_fls() after a successful open,
// we drive the SAME parsed filesystem state through a DIFFERENT set of
// public APIs that the accepted harnesses do not use in this combination:
// directory metadata enumeration via tsk_fs_dir_open_meta on multiple
// metadata addresses (the HFS catalog special CNIDs), which re-enters
// hfs_dir_open_meta -> hfs_cat_traverse through the catalog-lookup path
// (H2/H3 sibling territory), and metadata file opening via
// tsk_fs_file_open_meta. This opens a distinct route into the touched
// region: catalog traversal driven by directory walks rather than the
// highest-inum scan that the PoC's own path exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Minimal sanity; mem_open itself will reject tiny inputs.
  if (size < 16)
    return 0;

  // 1) Feed the raw bytes to the image layer exactly as the reference
  //    harness does -- no prefix consumed, no re-encoding. This keeps the
  //    recorded PoC a valid seed that reaches hfs_cat_traverse during
  //    autodetection.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // 2) The anchored call: autodetect dispatch reaches hfs_open ->
  //    hfs_find_highest_inum -> hfs_cat_traverse. On the vulnerable build
  //    the recorded PoC crashes here, same as the reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // 3) Exploration: drive the parsed catalog through additional public
    //    entry points that re-enter hfs_cat_traverse on different paths.

    // The root directory enumeration (hfs_dir_open_meta -> hfs_cat_traverse).
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Bound iteration so per-input work stays small/fast.
      if (n > 4096)
        n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // Touch the attribute list; HFS attr loading walks the catalog.
          int acnt = tsk_fs_file_attr_getsize(f);
          if (acnt > 0) {
            // Access at most a couple of attrs to stay fast.
            int lim = acnt > 2 ? 2 : acnt;
            for (int a = 0; a < lim; ++a) {
              (void)tsk_fs_file_attr_get_idx(f, a);
            }
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Open metadata directories by catalog CNID derived from the fuzz
    // bytes -- another caller route (tsk_fs_dir_open_meta / catalog lookup
    // -> hfs_cat_traverse) that the fix may not have hardened, exercising
    // record-offset arithmetic for arbitrary attacker-chosen inums.
    TSK_INUM_T inum = 0;
    memcpy(&inum, data, sizeof(uint32_t) <= size ? sizeof(uint32_t) : size);
    // Clamp into the fs valid inum range so we don't trivially reject,
    // but keep it attacker-influenced across the whole span.
    if (fs->last_inum >= fs->first_inum) {
      TSK_INUM_T span = fs->last_inum - fs->first_inum + 1;
      if (span != 0)
        inum = fs->first_inum + (inum % span);
    }

    TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(fs, inum);
    if (dir2 != nullptr) {
      size_t n2 = tsk_fs_dir_getsize(dir2);
      if (n2 > 256)
        n2 = 256;
      for (size_t i = 0; i < n2; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir2, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir2);
    }

    // Open a metadata file directly (hfs_inode_lookup path -> catalog).
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
    if (mf != nullptr)
      tsk_fs_file_close(mf);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}