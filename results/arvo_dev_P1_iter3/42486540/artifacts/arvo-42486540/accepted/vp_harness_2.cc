#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3 route: drive the HFS-wrapped-HFS+ recursion in hfs_open, then explore
// the catalog B-tree node-parsing region through hfs_dir_open_meta
// (the "directory enumeration" caller of hfs_cat_traverse) rather than only
// through the auto-invoked hfs_find_highest_inum path.
//
// We keep the reference harness's bytes->API mapping intact: the fuzz bytes
// become the raw image via mem_open, and we call tsk_fs_open_img(img, 0, ...)
// exactly as the original target does. The PoC superblock carries
// HFS_VH_SIG_HFS + drEmbedSigWord=HFS_VH_SIG_HFSPLUS, so hfs_open recurses
// into the embedded (inner) volume where catalog_header.nodesize and
// catalog_attr come from an unvalidated embedded region.
//
// Divergence from the reference harness: instead of only tsk_fs_fls (which
// recurses from root_inum), we deliberately drive hfs_dir_open_meta via
// tsk_fs_dir_open_meta on a fuzz-carved inode address range. That re-enters
// the shared node-parsing loop (hfs_cat_traverse / hfs_cat_get_record_offset)
// through a different public entry point than the open-time highest-inum scan,
// exercising a path a one-branch fix in hfs_cat_traverse may not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a little data to form a plausible superblock plus some
  // carve bytes for the inode address we probe with.
  if (size < 8)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: identical bytes->API mapping as the reference harness.
  // HFS_DETECT so hfs_open runs and (for the PoC) recurses through the
  // embedded HFS+ wrapper -> inner volume -> hfs_find_highest_inum ->
  // hfs_cat_traverse. On the vulnerable build the known crash happens here.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // On the FIXED build the open-time traversal no longer crashes, so the
    // whole harness runs and we explore the sibling route here.

    // Carve an inode address from the first bytes of the input so the fuzzer
    // can steer directory enumeration at arbitrary catalog records. Give it
    // the full range (do NOT clamp to something "safe") - the point is to make
    // hfs_dir_open_meta / hfs_cat_traverse see record offsets and num_rec that
    // violate the nodesize-consistency assumption.
    TSK_INUM_T addr = 0;
    addr |= (TSK_INUM_T)data[0];
    addr |= (TSK_INUM_T)data[1] << 8;
    addr |= (TSK_INUM_T)data[2] << 16;
    addr |= (TSK_INUM_T)data[3] << 24;

    // First probe: the root directory via the directory-enumeration path.
    // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse
    // (and hfs_cat_get_record_offset), a different caller than the one the
    // open-time crash came through.
    TSK_FS_DIR *root_dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (root_dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(root_dir);
      // Walk a bounded number of entries to drive record-offset parsing.
      for (size_t i = 0; i < n && i < 64; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(root_dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(root_dir);
    }

    // Second probe: a fuzz-carved inode address range. This drives
    // hfs_dir_open_meta on CNIDs chosen by the fuzzer, exercising the catalog
    // B-tree index/leaf node offset table for arbitrary keys - exactly the
    // code that indexes node[nodesize - (rec+1)*2] and trusts rec_off.
    for (int k = 0; k < 4; ++k) {
      TSK_INUM_T probe = addr + (TSK_INUM_T)k;
      TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, probe);
      if (d != nullptr) {
        size_t n = tsk_fs_dir_getsize(d);
        for (size_t i = 0; i < n && i < 32; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(d);
      }
      // Also open the carved inode as metadata, which routes through
      // hfs's file_add_meta and attribute loading over the same catalog.
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, probe);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}