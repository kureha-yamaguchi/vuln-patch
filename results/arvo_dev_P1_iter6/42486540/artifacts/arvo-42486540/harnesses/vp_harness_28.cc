#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC straight through the anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//   hfs_find_highest_inum -> hfs_cat_traverse
// EXACTLY as the reference harness feeds bytes (whole buffer as the image,
// offset 0, autodetect type), so the PoC still reproduces the crash.
// Then EXPLORE: after a successful open (fixed build), re-drive the same
// parsed state through additional directory-walk / metadata call paths that
// also re-enter hfs_cat_traverse (hfs_dir_open_meta, hfs_find_highest_inum
// via re-open), opening routes the reference harness does not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) Same byte-to-API mapping as the reference harness: the whole buffer is
  //    the in-memory image; open at offset 0 with autodetect type. This is the
  //    exact anchor path the recorded PoC crashes on.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: this is where the PoC detonates on the vulnerable build inside
  // hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // --- EXPLORE on the fixed build, where the anchor no longer crashes. ---
    // All of these re-enter the catalog B-tree walk (hfs_cat_traverse) through
    // call paths the reference harness never exercises for this input.

    // Route A: directory enumeration via meta inum (-> hfs_dir_open_meta ->
    // hfs_cat_traverse with a key-search callback), driving the same trusted
    // catalog-header fields through a different traversal entry.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Cap to keep per-input work small/fast.
      if (n > 4096) n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // Touch metadata to drive attribute reads through the catalog.
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Route B: open the last/first inums directly as metadata, again forcing
    // catalog lookups (-> hfs_cat_get_record_offset -> hfs_cat_traverse) with
    // inum values derived from the (attacker-controlled) volume header.
    TSK_INUM_T probes[4];
    probes[0] = fs->root_inum;
    probes[1] = fs->first_inum;
    probes[2] = fs->last_inum;
    probes[3] = fs->last_inum;  // boundary re-probe
    for (int i = 0; i < 4; ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, probes[i]);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}