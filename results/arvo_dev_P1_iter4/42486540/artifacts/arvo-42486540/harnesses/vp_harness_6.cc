#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 route: drive the recorded PoC bytes into tsk_fs_open_img with
// TSK_FS_TYPE_DETECT exactly as the reference harness does (so the PoC still
// reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse, including the
// HFS-wrapped-HFS+ recursion branch inside hfs_open), and then EXPLORE a new
// route into the catalog B-tree traversal that no accepted harness takes:
// metadata/directory enumeration (tsk_fs_dir_open_meta / tsk_fs_file_open_meta),
// which reaches hfs_cat_traverse via hfs_dir_open_meta and
// hfs_cat_get_record_offset -- distinct callers of the vulnerable function.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness byte-to-API mapping for the PoC exactly:
  // raw bytes straight into the in-memory image, autodetect dispatch.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: same call the reference harness makes. For a PoC shaped as an
  // HFS wrapper (signature HFS_VH_SIG_HFS, drEmbedSigWord == HFS+), hfs_open
  // recurses into the embedded volume and traverses the inner (corrupt)
  // catalog B-tree here.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: reach hfs_cat_traverse through callers the reference harness
    // and earlier harnesses do not exercise this way.

    // Route A: open the root directory's metadata directly. This funnels
    // through tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse,
    // a distinct caller of the vulnerable function.
    TSK_FS_DIR *root_dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (root_dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(root_dir);
      // Walk a bounded number of entries; each tsk_fs_dir_get can trigger
      // further catalog lookups via hfs_cat_get_record_offset.
      size_t limit = n < 64 ? n : 64;
      for (size_t i = 0; i < limit; i++) {
        TSK_FS_FILE *f = tsk_fs_dir_get(root_dir, i);
        if (f == nullptr)
          continue;

        // Enumerate attributes to drive deeper catalog/record parsing.
        int acnt = tsk_fs_file_attr_getsize(f);
        if (acnt > 0) {
          int alimit = acnt < 8 ? acnt : 8;
          for (int a = 0; a < alimit; a++) {
            (void)tsk_fs_file_attr_get_idx(f, a);
          }
        }

        // If this entry has a meta address, open its metadata directly:
        // tsk_fs_file_open_meta -> catalog record offset lookup
        // (hfs_cat_get_record_offset -> hfs_cat_traverse), another sibling
        // caller path into the trusted record-offset arithmetic.
        if (f->name != nullptr && f->name->meta_addr != 0) {
          TSK_INUM_T child = f->name->meta_addr;
          TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, child);
          if (mf != nullptr) {
            tsk_fs_file_close(mf);
          }

          // Also try opening the child as a directory's metadata, hitting
          // hfs_dir_open_meta for subdirectories.
          TSK_FS_DIR *subdir = tsk_fs_dir_open_meta(fs, child);
          if (subdir != nullptr) {
            tsk_fs_dir_close(subdir);
          }
        }

        tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(root_dir);
    }

    // Route B: open a small range of metadata addresses directly, driving
    // hfs_cat_get_record_offset -> hfs_cat_traverse with attacker-influenced
    // CNIDs carved from the fuzz bytes (give the fuzzer the whole range; do
    // not clamp to safe values).
    TSK_INUM_T seed = 0;
    if (size >= 4) {
      seed = (TSK_INUM_T)data[0] | ((TSK_INUM_T)data[1] << 8) |
             ((TSK_INUM_T)data[2] << 16) | ((TSK_INUM_T)data[3] << 24);
    }
    for (TSK_INUM_T k = 0; k < 8; k++) {
      TSK_INUM_T inum = seed + k;
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (mf != nullptr) {
        tsk_fs_file_close(mf);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}