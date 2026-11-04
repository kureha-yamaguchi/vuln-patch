#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2: hfs_dir_open_meta
//
// Anchor: feed (data,size) to tsk_fs_open_img exactly as the reference
// harness does (mem_open then tsk_fs_open_img at offset 0). The PoC was
// shaped for this mapping and must crash in hfs_cat_traverse during
// hfs_open -> hfs_find_highest_inum (the original faulting path).
//
// Explore: after the filesystem opens, drive the SAME parsed catalog state
// through the directory-walk entry point (tsk_fs_dir_open_meta on the root
// inum and a few sibling inums), which re-enters hfs_cat_traverse via
// hfs_dir_open_meta -- a different traversal callback over the same
// unvalidated catalog B-tree header (nodesize / rootNode / totalNodes /
// per-record offsets).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Keep the reference harness's byte-to-API mapping verbatim for the anchor.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Autodetect so the HFS opener (hfs_open) is reached exactly as the PoC
  // expects (this is the path that faults in the vulnerable build).
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // --- Exploration: directory-walk path into hfs_cat_traverse. ---
    // tsk_fs_dir_open_meta -> (HFS) hfs_dir_open_meta -> hfs_cat_traverse
    // with the directory-enumeration callback, over the same catalog header.

    // Root directory.
    TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d != nullptr) {
      size_t n = tsk_fs_dir_getsize(d);
      // Cap work so the fuzzer stays fast; the crash is in the traverse,
      // not in iterating many entries.
      if (n > 64) n = 64;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
        if (f != nullptr) {
          // Re-enter the catalog B-tree for each child inode too, so a
          // crafted index-node offset in a child's metadata lookup is
          // exercised along the dir-walk path.
          if (f->meta != nullptr) {
            TSK_FS_DIR *sub =
                tsk_fs_dir_open_meta(fs, f->meta->addr);
            if (sub != nullptr)
              tsk_fs_dir_close(sub);
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(d);
    }

    // Drive a few attacker-influenced inums directly through the same
    // directory-open path. Carve the inum from the fuzz bytes so libFuzzer
    // gets the full range (do not clamp to "safe" values).
    if (size >= 8) {
      TSK_INUM_T inum = 0;
      for (int b = 0; b < 8; ++b)
        inum = (inum << 8) | (TSK_INUM_T)data[b];
      TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, inum);
      if (d2 != nullptr)
        tsk_fs_dir_close(d2);

      // Also hit the metadata-open route (hfs_dir_open_meta is reached via
      // the directory machinery; file_open_meta re-walks the catalog too).
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}